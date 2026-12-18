import crypto from "node:crypto";
import { describe, expect, it } from "@secretvault/testing";
import { buildContextAad, decryptSecret, encryptSecret, ENCRYPTION_PURPOSE } from "@secretvault/shared";
import { registerCreateSecret } from "./tools/createSecret.js";
import { registerRotateSecret } from "./tools/rotateSecret.js";
import type { Principal } from "./authz.js";

// Regression coverage for the MCP secret tools' envelope binding: REST creates
// bind ciphertext AAD to (userId, secretId) (SV-AUD-005) and every reader
// (proxy, reveal, runner) decrypts with that AAD. The MCP tools must do the
// same, or MCP-created/rotated secrets become undecryptable everywhere else.

type Row = Record<string, any>;

class FakeQuery {
  private operation: "select" | "insert" | "update" = "select";
  private payload: Row | Row[] | null = null;
  private filters: Array<[string, unknown]> = [];

  constructor(private readonly db: FakeSupabase, private readonly table: string) {}

  select(): this {
    return this;
  }

  eq(column: string, value: unknown): this {
    this.filters.push([column, value]);
    return this;
  }

  insert(payload: Row | Row[]): this {
    this.operation = "insert";
    this.payload = payload;
    return this;
  }

  update(payload: Row): this {
    this.operation = "update";
    this.payload = payload;
    return this;
  }

  single(): Promise<{ data: Row | null; error: Row | null }> {
    return this.singleResult(false);
  }

  maybeSingle(): Promise<{ data: Row | null; error: Row | null }> {
    return this.singleResult(true);
  }

  private async singleResult(optional: boolean): Promise<{ data: Row | null; error: Row | null }> {
    const result = await this.execute();
    if (result.error) return result as { data: Row | null; error: Row | null };
    const rows = result.data as Row[];
    if (rows.length === 0) {
      return { data: null, error: optional ? null : { message: "not found" } };
    }
    return { data: rows[0] ?? null, error: null };
  }

  then<TResult1 = { data: unknown; error: null }, TResult2 = never>(
    onfulfilled?: ((value: { data: unknown; error: null }) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
  ): Promise<TResult1 | TResult2> {
    return this.execute().then(onfulfilled as any, onrejected as any);
  }

  private async execute(): Promise<{ data: unknown; error: Row | null }> {
    const rows = this.db.rows(this.table);
    const matches = rows.filter((row) => this.filters.every(([column, value]) => row[column] === value));
    if (this.operation === "insert") {
      const inserts = Array.isArray(this.payload) ? this.payload : [this.payload ?? {}];
      const created = inserts.map((payload) => {
        const row = { id: payload.id ?? crypto.randomUUID(), ...payload };
        rows.push(row);
        return row;
      });
      return { data: created, error: null };
    }
    if (this.operation === "update") {
      for (const row of matches) Object.assign(row, this.payload ?? {});
      return { data: matches, error: null };
    }
    return { data: matches, error: null };
  }
}

class FakeSupabase {
  private readonly tables: Record<string, Row[]> = { secrets: [], access_logs: [] };

  from(table: string): FakeQuery {
    return new FakeQuery(this, table);
  }

  rows(table: string): Row[] {
    return this.tables[table] ?? (this.tables[table] = []);
  }
}

const masterKey = Buffer.alloc(32, 7);
const principal: Principal = {
  userId: "user-1",
  username: "tester",
  clientId: "client-1",
  credentialType: "linking_key",
  isAdmin: false,
  scopes: ["mcp:write", "mcp:read"],
};

function captureHandlers(register: (server: any, supabase: any, key: Buffer, p: Principal) => void, supabase: FakeSupabase) {
  const handlers: Record<string, (args: any) => Promise<any>> = {};
  const fakeServer = {
    tool: (name: string, _desc: string, _schema: unknown, cb: (args: any) => Promise<any>) => {
      handlers[name] = cb;
    },
  };
  register(fakeServer, supabase, masterKey, principal);
  return handlers;
}

async function decryptAsReader(blob: string, secretId: string): Promise<string> {
  return decryptSecret(blob, masterKey, {
    purpose: ENCRYPTION_PURPOSE.SECRET,
    aad: buildContextAad(ENCRYPTION_PURPOSE.SECRET, { userId: principal.userId, recordId: secretId }),
  });
}

describe("MCP secret tools envelope binding (SV-AUD-005)", () => {
  it("create_secret stores a blob the AAD-bound readers can decrypt", async () => {
    const supabase = new FakeSupabase();
    const handlers = captureHandlers(registerCreateSecret, supabase);
    const result = await handlers.create_secret({
      name: "My_Service_Token",
      value: "created-via-mcp-value",
      environment: "development",
      tags: [],
    });
    const text = result.content[0].text as string;
    expect(text).toContain("created");
    const row = supabase.rows("secrets")[0];
    expect(row).toBeTruthy();
    expect(await decryptAsReader(row.encrypted_blob, row.id)).toBe("created-via-mcp-value");
  });

  it("rotate_secret re-encrypts bound to the existing record id", async () => {
    const supabase = new FakeSupabase();
    const secretId = crypto.randomUUID();
    const { encrypted } = await encryptSecret("old-value", masterKey, {
      purpose: ENCRYPTION_PURPOSE.SECRET,
      aad: buildContextAad(ENCRYPTION_PURPOSE.SECRET, { userId: principal.userId, recordId: secretId }),
    });
    supabase.rows("secrets").push({
      id: secretId,
      name: "svc_token",
      display_name: "Svc_Token",
      user_id: principal.userId,
      encrypted_blob: encrypted,
    });

    const handlers = captureHandlers(registerRotateSecret, supabase);
    const result = await handlers.rotate_secret({ name: "Svc_Token", new_value: "rotated-via-mcp-value" });
    expect(result.content[0].text as string).toContain("rotated");
    const row = supabase.rows("secrets")[0];
    expect(await decryptAsReader(row.encrypted_blob, secretId)).toBe("rotated-via-mcp-value");
  });
});
