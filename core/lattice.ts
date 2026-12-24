import type { TaintLabel } from './types';

/**
 * Formal Denning Information-Flow Product Lattice:
 *   L = (C × I, ⊑, ⊔, ⊥)
 * where:
 *   C = { 0: PUBLIC, 1: SECRET }       (confidentiality axis)
 *   I = { 0: TRUSTED, 1: UNTRUSTED }   (integrity axis)
 *   Order: (c1, i1) ⊑ (c2, i2)  <=>  c1 <= c2  AND  i1 <= i2
 *   Join:  (c1, i1) ⊔ (c2, i2)  =    (max(c1, c2), max(i1, i2))
 *   Bottom ⊥ = (0, 0) [CLEAN]
 *   Top    ⊤ = (1, 1) [SECRET ⊔ UNTRUSTED]
 */
export interface LatticePoint {
  /** Confidentiality level: 0 = PUBLIC, 1 = SECRET */
  c: 0 | 1;
  /** Integrity taint level: 0 = TRUSTED, 1 = UNTRUSTED */
  i: 0 | 1;
}

export const LATTICE_BOTTOM: LatticePoint = Object.freeze({ c: 0, i: 0 });
export const LATTICE_UNTRUSTED: LatticePoint = Object.freeze({ c: 0, i: 1 });
export const LATTICE_SECRET: LatticePoint = Object.freeze({ c: 1, i: 0 });
export const LATTICE_TOP: LatticePoint = Object.freeze({ c: 1, i: 1 });

export const ALL_LATTICE_POINTS: readonly LatticePoint[] = Object.freeze([
  LATTICE_BOTTOM,
  LATTICE_UNTRUSTED,
  LATTICE_SECRET,
  LATTICE_TOP,
]);

export function latticeJoin(a: LatticePoint, b: LatticePoint): LatticePoint {
  return {
    c: (a.c | b.c) as 0 | 1,
    i: (a.i | b.i) as 0 | 1,
  };
}

export function latticeLeq(a: LatticePoint, b: LatticePoint): boolean {
  return a.c <= b.c && a.i <= b.i;
}

export function latticeEqual(a: LatticePoint, b: LatticePoint): boolean {
  return a.c === b.c && a.i === b.i;
}

export function latticeFromLabels(labels: readonly TaintLabel[]): LatticePoint {
  let acc: LatticePoint = { ...LATTICE_BOTTOM };
  for (const label of labels) {
    if (label === 'SECRET') acc = latticeJoin(acc, LATTICE_SECRET);
    if (label === 'UNTRUSTED') acc = latticeJoin(acc, LATTICE_UNTRUSTED);
  }
  return acc;
}

export function latticeToLabels(point: LatticePoint): TaintLabel[] {
  const out: TaintLabel[] = [];
  if (point.i === 1) out.push('UNTRUSTED');
  if (point.c === 1) out.push('SECRET');
  return out;
}

export function formatLatticePoint(point: LatticePoint): string {
  const code = `(${point.c},${point.i})`;
  if (point.c === 1 && point.i === 1) return `${code} ⊤ SECRET+UNTRUSTED`;
  if (point.c === 1) return `${code} SECRET`;
  if (point.i === 1) return `${code} UNTRUSTED`;
  return `${code} ⊥ CLEAN`;
}

/**
 * Exhaustive finite proof check over all 4×4×4 triples verifying that
 * L = (C × I, ⊑, ⊔, ⊥) satisfies every bounded join-semilattice axiom.
 */
export function verifyLatticeAxioms(): {
  valid: boolean;
  elementsChecked: number;
  triplesChecked: number;
  axioms: {
    idempotence: boolean;
    commutativity: boolean;
    associativity: boolean;
    identityBottom: boolean;
    absorptionTop: boolean;
    monotonicity: boolean;
    egressNonInterference: boolean;
  };
} {
  let idempotence = true;
  let commutativity = true;
  let associativity = true;
  let identityBottom = true;
  let absorptionTop = true;
  let monotonicity = true;
  let egressNonInterference = true;
  let triplesChecked = 0;

  for (const a of ALL_LATTICE_POINTS) {
    if (!latticeEqual(latticeJoin(a, a), a)) idempotence = false;
    if (!latticeEqual(latticeJoin(a, LATTICE_BOTTOM), a)) identityBottom = false;
    if (!latticeEqual(latticeJoin(a, LATTICE_TOP), LATTICE_TOP)) absorptionTop = false;
    // Non-interference invariant: any state with c=1 dominates SECRET (0,1)->(1,0)
    if (a.c === 1 && !latticeLeq(LATTICE_SECRET, a)) egressNonInterference = false;

    for (const b of ALL_LATTICE_POINTS) {
      if (!latticeEqual(latticeJoin(a, b), latticeJoin(b, a))) commutativity = false;
      if (!latticeLeq(a, latticeJoin(a, b)) || !latticeLeq(b, latticeJoin(a, b))) {
        monotonicity = false;
      }
      // Cross-agent join never lowers confidentiality
      if (a.c === 1 && latticeJoin(a, b).c !== 1) egressNonInterference = false;

      for (const c of ALL_LATTICE_POINTS) {
        triplesChecked += 1;
        const left = latticeJoin(latticeJoin(a, b), c);
        const right = latticeJoin(a, latticeJoin(b, c));
        if (!latticeEqual(left, right)) associativity = false;
      }
    }
  }

  const valid =
    idempotence &&
    commutativity &&
    associativity &&
    identityBottom &&
    absorptionTop &&
    monotonicity &&
    egressNonInterference;

  return {
    valid,
    elementsChecked: ALL_LATTICE_POINTS.length,
    triplesChecked,
    axioms: {
      idempotence,
      commutativity,
      associativity,
      identityBottom,
      absorptionTop,
      monotonicity,
      egressNonInterference,
    },
  };
}
