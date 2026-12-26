"""Shared NEON dot and matrix encoding catalog for compatibility probes and differential tests."""
###############
# ARM encodings, lane selection and register overlap patterns
###############
VECTOR = {"sdot": 0x0E809400, "udot": 0x2E809400, "usdot": 0x0E809C00}
INDEXED = {"sdot": 0x0F80E000, "udot": 0x2F80E000, "usdot": 0x0F80F000, "sudot": 0x0F00F000}
MATRIX = {"smmla": 0x4E80A400, "ummla": 0x6E80A400, "usmmla": 0x4E80AC00}
FORMS = [(op, code | q << 30, 2 << q, -1) for op, code in VECTOR.items() for q in range(2)]
FORMS += [(op, code | q << 30 | (idx & 1) << 21 | (idx >> 1) << 11, 2 << q, idx)
          for op, code in INDEXED.items() for q in range(2) for idx in range(4)]
FORMS += [(op, code, 4, -1) for op, code in MATRIX.items()]
REGS = (0, 17, 31)
ALIASES = [(0, 1, 2), (1, 1, 2), (2, 1, 2), (0, 1, 1), (1, 1, 1)]
