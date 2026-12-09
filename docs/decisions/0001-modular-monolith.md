# 0001: Modular monolith

Status: proposed. Date: 2026-12-08.

## Context
A small team of agents and one human is building many related domains that must be correlated.

## Decision
One deployable FastAPI application with domain packages and one-way dependencies. Scanners and
heavy ML jobs run as separate isolated processes when they arrive, for safety rather than scale.

## Consequences
Simple local setup, transactions and refactoring. Boundaries rely on review and tests.
Revisit if a module needs independent scaling or a separate security perimeter.
