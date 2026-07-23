import { resolveTarget, DEFAULT_PORT } from "../src/core/target.js";
import type { FoundryCredential } from "../src/core/credentials.js";

function cred(overrides: Partial<FoundryCredential> = {}): FoundryCredential {
  return { _id: "c", hostname: "example.com", password: "p", userid: "u", ...overrides };
}

describe("resolveTarget", () => {
  test("defaults to port 443 and uses the host as the TLS server name", () => {
    expect(resolveTarget(cred())).toEqual({
      host: "example.com",
      port: DEFAULT_PORT,
      servername: "example.com",
      authority: "example.com",
    });
  });

  test("honours an explicit port field", () => {
    expect(resolveTarget(cred({ port: 30000 }))).toMatchObject({
      host: "example.com",
      port: 30000,
      authority: "example.com:30000",
    });
  });

  test("honours a :port suffix on the hostname", () => {
    expect(resolveTarget(cred({ hostname: "example.com:3000" }))).toMatchObject({
      host: "example.com",
      port: 3000,
      authority: "example.com:3000",
    });
  });

  test("an explicit port field wins over a :port suffix", () => {
    expect(resolveTarget(cred({ hostname: "example.com:3000", port: 8443 }))).toMatchObject({
      port: 8443,
      authority: "example.com:8443",
    });
  });

  test("strips a scheme and trailing path from the hostname", () => {
    expect(resolveTarget(cred({ hostname: "https://192.168.1.128/" }))).toMatchObject({
      host: "192.168.1.128",
      port: DEFAULT_PORT,
      authority: "192.168.1.128",
    });
  });

  test("strips a scheme while keeping a port suffix", () => {
    expect(resolveTarget(cred({ hostname: "https://192.168.1.128:3000/join" }))).toMatchObject({
      host: "192.168.1.128",
      port: 3000,
      authority: "192.168.1.128:3000",
    });
  });

  test("servername overrides the host so the certificate still validates", () => {
    expect(
      resolveTarget(cred({ hostname: "127.0.0.1", port: 3000, servername: "foundry.example.com" }))
    ).toEqual({
      host: "127.0.0.1",
      port: 3000,
      servername: "foundry.example.com",
      authority: "127.0.0.1:3000",
    });
  });

  test("omits the port from the authority when it is the default", () => {
    expect(resolveTarget(cred({ port: 443 })).authority).toBe("example.com");
  });

  test("rejects an empty hostname", () => {
    expect(() => resolveTarget(cred({ hostname: "  " }))).toThrow("empty hostname");
  });

  test("rejects an out-of-range port", () => {
    expect(() => resolveTarget(cred({ port: 0 }))).toThrow("invalid port");
    expect(() => resolveTarget(cred({ port: 70000 }))).toThrow("invalid port");
  });
});
