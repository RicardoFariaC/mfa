import { Database } from "bun:sqlite";

export const db = new Database("mfa.db");

db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    mfa_secret TEXT,
    mfa_enabled BOOLEAN DEFAULT FALSE
  )
`);

export type User = {
  id: number;
  username: string;
  password_hash: string;
  mfa_secret: string | null;
  mfa_enabled: boolean;
};
