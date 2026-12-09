export class EvidenceError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'EvidenceError';
    this.code = code;
    this.details = details;
  }

  toJSON() {
    return { code: this.code, message: this.message, ...this.details };
  }
}

export function requireEvidence(condition, code, message, details) {
  if (!condition) throw new EvidenceError(code, message, details);
}

export function messageFor(error) {
  if (error instanceof EvidenceError) return error.toJSON();
  return {
    code: error.code ?? 'IO',
    message: error.message,
  };
}
