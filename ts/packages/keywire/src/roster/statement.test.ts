import { hexToBytes as h, bytesToHex as hex } from "@noble/hashes/utils.js";
import { describe, expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/statement/statements.json";
import { Roster, verifyStatementProof } from "./state.ts";
import {
  encodeStatement,
  MAX_STATEMENT_DATA,
  parseStatement,
  type Signatory,
  type Statement,
  type StatementCode,
  StatementError,
  seedSigner,
  signStatement,
  statementId,
} from "./statement.ts";

const network = h(vectors.network_id);

type Expect = {
  ok: boolean;
  code?: string;
  role?: number;
  noise?: string;
  name?: string;
  node?: string;
};

// outcome is what a verification gives, in the vectors' terms.
function outcome(f: () => Signatory): Expect {
  try {
    const s = f();
    return {
      ok: true,
      role: s.role === "member" ? 1 : 2,
      noise: hex(s.noiseKey),
      name: s.name,
      ...(s.node && { node: hex(s.node) }),
    };
  } catch (e) {
    if (!(e instanceof StatementError)) throw e;
    return { ok: false, code: e.code };
  }
}

function codeOf(f: () => unknown): StatementCode | undefined {
  try {
    f();
    return undefined;
  } catch (e) {
    if (!(e instanceof StatementError)) throw e;
    return e.code;
  }
}

describe("statement vectors", () => {
  for (const c of vectors.signed) {
    test(`signs ${c.name}`, async () => {
      const st = await signStatement(
        seedSigner(h(c.seed)),
        h(c.network_id),
        c.purpose,
        h(c.data),
        c.domain,
      );
      expect(hex(encodeStatement(st))).toBe(c.statement);
      expect(hex(statementId(st))).toBe(c.id);
    });
  }
  for (const c of vectors.read) {
    test(`reads ${c.name}`, () => {
      let got: object;
      try {
        const st = parseStatement(h(c.statement));
        got = {
          ok: true,
          signer: hex(st.signer),
          purpose: st.purpose,
          ...(st.data.length && { data: hex(st.data) }),
        };
      } catch (e) {
        if (!(e instanceof StatementError)) throw e;
        got = { ok: false, code: e.code };
      }
      expect(got).toEqual(c.expect);
    });
  }
  for (const c of vectors.verify) {
    test(`verifies ${c.name}`, () => {
      const roster = Roster.open(network, c.roster.map(h), c.now);
      expect(
        outcome(() => roster.verifyStatement(parseStatement(h(c.statement)), c.purpose, c.now)),
      ).toEqual(c.expect);
      let proof: Uint8Array[] = [];
      try {
        proof = roster.signerProof(parseStatement(h(c.statement)).signer, c.now);
      } catch (e) {
        if (!(e instanceof StatementError)) throw e;
      }
      expect(proof.map(hex)).toEqual(c.signer_proof);
    });
  }
  for (const c of vectors.proofs) {
    test(`proves ${c.name}`, () => {
      expect(
        outcome(() =>
          verifyStatementProof(
            network,
            parseStatement(h(c.statement)),
            c.purpose,
            c.proof.map(h),
            c.now,
            c.domain,
          ),
        ),
      ).toEqual(c.expect);
    });
  }
  test("cover every code", () => {
    const seen = new Set<string>();
    for (const c of [...vectors.read, ...vectors.verify, ...vectors.proofs])
      if (c.expect.code) seen.add(c.expect.code);
    for (const code of [
      "size",
      "version",
      "purpose",
      "data",
      "signer_key",
      "signature",
      "proof",
      "conflict",
      "not_signer",
    ])
      expect(seen.has(code), code).toBe(true);
  });
});

describe("signing", () => {
  test("refuses what a statement may not hold, and copies its data", async () => {
    const signer = seedSigner(new Uint8Array(32).fill(7));
    await expect(signStatement(signer, network, "Doc", new Uint8Array())).rejects.toThrow(
      StatementError,
    );
    await expect(
      signStatement(signer, network, "doc", new Uint8Array(MAX_STATEMENT_DATA + 1)),
    ).rejects.toThrow(StatementError);
    const data = Uint8Array.of(1, 2);
    const st = await signStatement(signer, network, "doc", data);
    data[0] = 9;
    expect(st.data[0]).toBe(1);
    expect(codeOf(() => parseStatement(new Uint8Array(10)))).toBe("size");
  });
  test("checks a signer's signature before copying it", async () => {
    const real = seedSigner(new Uint8Array(32).fill(7));
    // Reading any byte of it throws: a copy before the check would.
    const bad = {
      length: 1 << 30,
      get 0(): number {
        throw new Error("copied before it was checked");
      },
    } as unknown as Uint8Array;
    const signer = { publicKey: real.publicKey, sign: async () => bad };
    await expect(signStatement(signer, network, "doc", new Uint8Array())).rejects.toThrow(
      StatementError,
    );
    const long = { publicKey: real.publicKey, sign: async () => new Uint8Array(65) };
    await expect(signStatement(long, network, "doc", new Uint8Array())).rejects.toThrow(
      StatementError,
    );
  });

  test("encodes only a statement within its bounds, built or changed by hand", async () => {
    const signer = seedSigner(new Uint8Array(32).fill(7));
    const st = await signStatement(signer, network, "doc", Uint8Array.of(1));
    const cases: [string, Statement, StatementCode][] = [
      ["purpose of 300 bytes", { ...st, purpose: "a".repeat(300) }, "purpose"],
      ["purpose of 65 bytes", { ...st, purpose: "a".repeat(65) }, "purpose"],
      ["empty purpose", { ...st, purpose: "" }, "purpose"],
      ["purpose outside its set", { ...st, purpose: "Doc" }, "purpose"],
      ["data of 1025 bytes", { ...st, data: new Uint8Array(MAX_STATEMENT_DATA + 1) }, "data"],
      ["data of 1 MiB", { ...st, data: new Uint8Array(1 << 20) }, "data"],
      ["signer of 31 bytes", { ...st, signer: new Uint8Array(31) }, "signer_key"],
      ["signature of 65 bytes", { ...st, signature: new Uint8Array(65) }, "signature"],
    ];
    for (const [name, bad, code] of cases) {
      expect(
        codeOf(() => encodeStatement(bad)),
        name,
      ).toBe(code);
      expect(
        codeOf(() => statementId(bad)),
        name,
      ).toBe(code);
    }
    // Changed after signing, in place.
    st.purpose = "a".repeat(256);
    expect(codeOf(() => encodeStatement(st))).toBe("purpose");
  });

  test("checks the purpose before the signature", async () => {
    const signer = seedSigner(new Uint8Array(32).fill(7));
    const st = await signStatement(signer, network, "doc", new Uint8Array());
    st.signature[0]! ^= 1;
    const roster = Roster.open(network, [], 0);
    expect(codeOf(() => roster.verifyStatement(st, "other", 0))).toBe("purpose");
    expect(codeOf(() => roster.verifyStatement(st, "doc", 0))).toBe("signature");
    expect(codeOf(() => verifyStatementProof(network, st, "other", [], 0))).toBe("purpose");
  });
});
