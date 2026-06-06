import { spawn, type ChildProcess } from "node:child_process";
import { writeFile, mkdtemp } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import { isAuthorizedMcpBearer, normalizeMcpAuthToken } from "../src/runtime/mcp-auth.js";
import {
  buildMcpRoutePatterns,
  buildPublicMcpPath,
  isAuthorizedMcpPath,
  sanitizeMcpRouteForAudit
} from "../src/runtime/mcp-routes.js";

describe("public MCP path token routing", () => {
  test("keeps /mcp authorized when no public path token is configured", () => {
    expect(buildMcpRoutePatterns(undefined)).toEqual(["/mcp"]);
    expect(isAuthorizedMcpPath("/mcp", undefined)).toBe(true);
    expect(isAuthorizedMcpPath("/t/anything/mcp", undefined)).toBe(false);
  });

  test("requires the token-prefixed path when a public path token is configured", () => {
    const token = "0123456789abcdef0123456789abcdef";

    expect(buildMcpRoutePatterns(token)).toEqual(["/t/:publicPathToken/mcp"]);
    expect(buildPublicMcpPath(token)).toBe("/t/0123456789abcdef0123456789abcdef/mcp");
    expect(isAuthorizedMcpPath("/mcp", token)).toBe(false);
    expect(isAuthorizedMcpPath("/t/0123456789abcdef0123456789abcdef/mcp", token)).toBe(true);
    expect(isAuthorizedMcpPath("/t/wrong/mcp", token)).toBe(false);
  });

  test("sanitizes token-prefixed routes for audit logs", () => {
    expect(sanitizeMcpRouteForAudit("/mcp")).toBe("/mcp");
    expect(sanitizeMcpRouteForAudit("/t/0123456789abcdef0123456789abcdef/mcp")).toBe("/t/[token]/mcp");
    expect(sanitizeMcpRouteForAudit("/t/secret-token-value/mcp")).toBe("/t/[token]/mcp");
  });

  test("allows MCP requests without bearer auth when no auth token is configured", () => {
    expect(normalizeMcpAuthToken(undefined)).toBeUndefined();
    expect(normalizeMcpAuthToken("   ")).toBeUndefined();
    expect(isAuthorizedMcpBearer(undefined, undefined)).toBe(true);
    expect(isAuthorizedMcpBearer(undefined, "")).toBe(true);
  });

  test("requires an exact bearer token when auth is configured", () => {
    const token = "auth-token-value";

    expect(normalizeMcpAuthToken(` ${token} `)).toBe(token);
    expect(isAuthorizedMcpBearer(undefined, token)).toBe(false);
    expect(isAuthorizedMcpBearer(token, token)).toBe(false);
    expect(isAuthorizedMcpBearer("Basic auth-token-value", token)).toBe(false);
    expect(isAuthorizedMcpBearer("Bearer", token)).toBe(false);
    expect(isAuthorizedMcpBearer("Bearer   ", token)).toBe(false);
    expect(isAuthorizedMcpBearer("Bearer wrong-token", token)).toBe(false);
    expect(isAuthorizedMcpBearer(`Bearer ${token}`, token)).toBe(true);
    expect(isAuthorizedMcpBearer(`Bearer   ${token}`, token)).toBe(true);
    expect(isAuthorizedMcpBearer(`bearer ${token}`, token)).toBe(true);
    expect(isAuthorizedMcpBearer(`BeArEr\t${token}`, token)).toBe(true);
  });

  test("server enforces configured bearer auth on MCP routes", async () => {
    await withServer({ GPT_REPO_AUTH_TOKEN: "server-auth-token" }, async (baseUrl) => {
      const missingAuth = await requestMcp(baseUrl, "POST", "/mcp");
      expect(missingAuth.status).toBe(401);
      expect(missingAuth.headers.get("www-authenticate")).toBe('Bearer realm="gpt-repo-mcp"');

      const wrongAuth = await requestMcp(baseUrl, "POST", "/mcp", "Bearer wrong-token");
      expect(wrongAuth.status).toBe(401);

      const correctAuth = await requestMcp(baseUrl, "POST", "/mcp", "bearer server-auth-token");
      expect(correctAuth.status).toBe(400);

      const deleteWithoutAuth = await requestMcp(baseUrl, "DELETE", "/mcp");
      expect(deleteWithoutAuth.status).toBe(401);

      const deleteWithAuth = await requestMcp(baseUrl, "DELETE", "/mcp", "BeArEr server-auth-token");
      expect(deleteWithAuth.status).toBe(400);
    });
  }, 15_000);

  test("server does not register bare /mcp when a public path token is configured", async () => {
    await withServer({
      GPT_REPO_PUBLIC_PATH_TOKEN: "public-path-token",
      GPT_REPO_AUTH_TOKEN: "server-auth-token"
    }, async (baseUrl) => {
      const barePath = await requestMcp(baseUrl, "POST", "/mcp", "Bearer server-auth-token");
      expect(barePath.status).toBe(404);

      const publicPathMissingAuth = await requestMcp(baseUrl, "POST", "/t/public-path-token/mcp");
      expect(publicPathMissingAuth.status).toBe(401);

      const publicPathWithAuth = await requestMcp(baseUrl, "POST", "/t/public-path-token/mcp", "Bearer server-auth-token");
      expect(publicPathWithAuth.status).toBe(400);

      const publicPathGetMissingAuth = await requestMcp(baseUrl, "GET", "/t/public-path-token/mcp");
      expect(publicPathGetMissingAuth.status).toBe(401);

      const publicPathGetWithAuth = await requestMcp(baseUrl, "GET", "/t/public-path-token/mcp", "bearer server-auth-token");
      expect(publicPathGetWithAuth.status).toBe(400);
    });
  }, 15_000);
});

async function requestMcp(baseUrl: string, method: "POST" | "GET" | "DELETE", path: string, authorization?: string): Promise<Response> {
  return fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      "content-type": "application/json",
      ...(authorization ? { authorization } : {})
    },
    body: method === "POST" ? JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) : undefined
  });
}

async function withServer(
  env: Record<string, string>,
  fn: (baseUrl: string) => Promise<void>
): Promise<void> {
  const port = await getFreePort();
  const root = await mkdtemp(join(tmpdir(), "gpt-repo-mcp-http-"));
  const configPath = join(root, "config.local.json");
  await writeFile(configPath, JSON.stringify({ repos: [], limits: {} }), "utf8");

  const child = spawn(process.execPath, ["--import", "tsx", "src/server.ts"], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      ...env,
      PORT: String(port),
      GPT_REPO_CONFIG: configPath,
      REPO_READER_CONFIG: configPath
    },
    stdio: ["ignore", "pipe", "pipe"]
  });

  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString();
  });

  try {
    await waitForHealth(port, child, () => stderr);
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await stopChild(child);
  }
}

async function waitForHealth(port: number, child: ChildProcess, getStderr: () => string): Promise<void> {
  const baseUrl = `http://127.0.0.1:${port}`;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if (child.exitCode !== null) {
      throw new Error(`Server exited before health check passed: ${getStderr()}`);
    }
    try {
      const response = await fetch(`${baseUrl}/health`);
      if (response.ok) {
        return;
      }
    } catch {
      // Retry until the server starts listening.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Timed out waiting for server health check: ${getStderr()}`);
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null) {
    return;
  }
  await new Promise<void>((resolve) => {
    child.once("exit", () => resolve());
    child.kill("SIGTERM");
    setTimeout(() => {
      if (child.exitCode === null) {
        child.kill("SIGKILL");
      }
    }, 1000);
  });
}

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        server.close(() => reject(new Error("Could not allocate test port.")));
        return;
      }
      server.close(() => resolve(address.port));
    });
  });
}
