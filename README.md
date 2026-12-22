# Mini Bank: Project Summary

# Overview

Mini Bank is a secure banking application built with Python, Flask, SQLite and JWT, with a browser front end. Customers can open accounts, deposit, withdraw, transfer money, view their history and download statements. Admins can monitor the bank and freeze accounts. The focus was on the things a financial system must get right: security, accuracy and data integrity.


# Security

1) Passwords are stored as hashes and never in plain text.
2) JWT login uses a short-lived access token and a longer refresh token, and logout cancels the token.
3) Role-based access means customers can't use admin features.
4) Customers can't view or use other people's accounts, and the error doesn't reveal whether an account number exists.
5) Database queries use placeholders to prevent SQL injection.

# Accuracy of money

1) Amounts are stored as whole paise instead of decimals, which avoids rounding errors.
2) Every amount is validated: it must be positive, have at most 2 decimal places, and stay under the limit.

# Data integrity (ACID)

1) Atomicity: transfers are all-or-nothing. The debit, credit and both ledger entries succeed or fail together.
2) Consistency: a database rule stops any balance from going below zero.
3) Isolation: a write lock stops two requests from spending the same balance.
4) Durability: committed data is saved to disk.

# Banking rules

1) No overdraft.
2) A per-transaction limit and a daily outgoing limit.
3) Frozen accounts can't transact.
4) A maximum of 5 accounts per customer.

# Auditability and quality

1) Every transaction is recorded with a reference number, and both sides of a transfer share the same reference.
2) Statements download as CSV, and history has pagination and filters.
3) Clear error messages for every failure.
4) Automated tests cover login, validation, transfers, limits, freezing and access control.