# First-order free delivery abuse (business logic flaw)

My first documented bug, found and reproduced on **my own demo store**.

- **Tested on:** Demo store, December 27, 2026
- **Type:** promotion abuse caused by a business logic flaw
- **Related classifications:** CWE-837, OWASP API6:2023

## The bug
The store offered free delivery on a first order but checked eligibility per account. Registering again with a new email unlocked the offer again.

## Steps to reproduce
1. Register account A and place an order. Delivery is free.
2. Log out and register account B with a different email.
3. Use the same phone, card, address and device.
4. Open checkout. Delivery is free again, but it should be charged.

## Impact
Lost delivery fees and inflated new-customer numbers.

## Proposed fix
At checkout, on the server, compare the order with orders from customers who already used the offer.

| Rule | Matching signal | Points |
| --- | --- | --- |
| C1 | Payment card fingerprint | 60 |
| C2 | Verified phone number | 60 |
| A1 | Normalised delivery address | 35 |
| D1 | Device or browser | 30 |
| N1 | IP address | 10 |

Under 30: free delivery. 30 to 59: verify by SMS, then score again. 60 or more: charge delivery.

```python
POINTS = {"card": 60, "phone": 60, "address": 35, "device": 30, "ip": 10}

def risk_score(order, past_orders):
    """Return (score, matched signals). Each signal counts once."""
    matched = {
        key for key in POINTS
        for past in past_orders
        if order.get(key) and order[key] == past.get(key)
    }
    return sum(POINTS[k] for k in matched), sorted(matched)

def decide(score):
    if score >= 60:
        return "charge"
    if score >= 30:
        return "verify"
    return "free"
```

## Limitations
- Changing phone, card, address and device together gets past these rules.
- People sharing a home may match, so support needs a manual override.
- Simultaneous orders need a database lock or constraint, not included here.
- Device and IP data may require consent or a privacy notice.

## Ethics
All testing was done on my own demo store. Don't test stores without permission.
