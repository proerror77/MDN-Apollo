// Multi-principal RBAC authentication & authorization for MDN Apollo Hub (v0.4.0).
// Roles: viewer (read-only), operator (rollouts/waves/releases/installations),
//        approver (change request approvals/rejections, recalls, freezes), admin (full access + keyring/webhooks).
import { createHash, timingSafeEqual } from 'node:crypto';

export const ROLES = new Set(['viewer', 'operator', 'approver', 'admin']);

const ROLE_PERMISSIONS = {
  viewer: new Set(['read']),
  operator: new Set(['read', 'operate']),
  approver: new Set(['read', 'approve', 'recall', 'freeze']),
  admin: new Set(['read', 'operate', 'approve', 'recall', 'freeze', 'admin']),
};

export function isNamedApprovalActor(id) {
  return typeof id === 'string' && Boolean(id.trim()) && id.trim() !== 'default-admin';
}

export function hashToken(token) {
  return createHash('sha256').update(String(token), 'utf8').digest('hex');
}

export class ApolloAuthenticator {
  /**
   * @param {object} opts
   * @param {string} [opts.operatorToken] - Backward-compatible single admin token
   * @param {Array<{ id: string, role: string, token?: string, tokenHash?: string }>} [opts.principals]
   */
  constructor({ operatorToken = null, principals = [] } = {}) {
    this.entries = [];
    if (operatorToken) {
      if (typeof operatorToken !== 'string' || operatorToken.length < 16) {
        throw new Error('Apollo Hub operatorToken must be at least 16 characters');
      }
      this.entries.push({
        id: 'default-admin',
        role: 'admin',
        hashBuf: Buffer.from(hashToken(operatorToken), 'hex'),
      });
    }
    for (const p of principals) {
      if (!p || typeof p.id !== 'string' || !p.id.trim()) throw new Error('Invalid principal id');
      if (!ROLES.has(p.role)) throw new Error(`Invalid principal role: ${p.role}`);
      let hex = p.tokenHash;
      if (!hex) {
        if (typeof p.token !== 'string' || p.token.length < 16) {
          throw new Error(`Principal ${p.id} requires a token (>=16 chars) or tokenHash`);
        }
        hex = hashToken(p.token);
      }
      if (!/^[a-f0-9]{64}$/.test(hex)) throw new Error(`Invalid SHA-256 tokenHash for principal ${p.id}`);
      this.entries.push({
        id: p.id.trim(),
        role: p.role,
        hashBuf: Buffer.from(hex, 'hex'),
      });
    }
    if (this.entries.length === 0) {
      throw new Error('Apollo Hub requires either operatorToken or at least one RBAC principal');
    }
  }

  authenticate(req) {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) return null;
    const raw = header.slice(7);
    if (!raw) return null;
    const candidateBuf = Buffer.from(hashToken(raw), 'hex');
    for (const entry of this.entries) {
      if (candidateBuf.length === entry.hashBuf.length && timingSafeEqual(candidateBuf, entry.hashBuf)) {
        return { id: entry.id, role: entry.role, permissions: [...ROLE_PERMISSIONS[entry.role]] };
      }
    }
    return null;
  }

  authorize(principal, permission) {
    if (!principal) return false;
    return ROLE_PERMISSIONS[principal.role]?.has(permission) ?? false;
  }
}
