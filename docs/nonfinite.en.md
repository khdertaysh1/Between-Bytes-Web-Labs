# Non-finite numeric validation
Open Code flaws → Non-finite amount validation. Supply amount as a string, not a special JSON numeric literal.

1. Send 25, then boundaries 0 and 100 to fixed: all should be accepted.
2. Set amount to NaN; send identical text to vulnerable and fixed. Compare accepted, finite, parsed_amount and actual HTTP status.
3. Try Infinity, -1, 101 and nonnumeric text. Both modes should reject them; an arbitrary error is not success.
4. Save reasoning and export evidence. Completion requires weak NaN acceptance, matching fixed denial and a valid fixed control. Hints and comparison views do not grant completion.

Float parsing/comparisons are real; the quote and account are synthetic, with no funds or external transport. Rejection is 422 without state mutation. The fix adds isfinite before range validation. Real financial systems also need integer units or Decimal, explicit precision and limits; this is not a production payment engine.

Publication review 2026-12-05: README/homepage/workflows provide no deployment URL; has_pages=false and Pages API returns 404. No published academy was opened or guessed. Main is still 96 cases. Pending proposals #3/#4/#5 remain untouched. This independent proposal has 97; combining all four additions requires 100 and count/version conflict review.
