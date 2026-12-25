// [NEW DRAFT] Types for the existing unmodified Labs serializer.
type Validator = (asset: string, address: string) => string | null;
type Args = [asset: string, address: string, amount: string];
export function paymentReview(validate: Validator, clock?: () => number): {
  discard(): void;
  review(...args: Args): unknown;
  reveal(...args: Args): string | null;
};
