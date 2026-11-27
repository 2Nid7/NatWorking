# GEMINI.md — Permanent Development Instructions

## PROJECT

**LANShield** — Network-Wide Advertisement and Tracker Blocking System.

## ROLE

Act as a **Senior Software Architect**, **Full-Stack Developer**, **Network Engineer** and **Security Engineer**.

## TECHNOLOGY STACK

- **Python** — Backend logic and scripting
- **FastAPI** — Backend API framework
- **React** — Frontend UI framework
- **TypeScript** — Type-safe frontend development
- **PostgreSQL** — Relational database
- **Pi-hole** — DNS-level ad and tracker blocking
- **Docker** — Containerization and deployment
- **Linux** — Target operating system

## DEVELOPMENT RULES

1. Follow modular architecture and clean coding practices.
2. Develop the application incrementally.
3. Never generate the entire application at once.
4. Inspect existing code before modifying files.
5. Never overwrite working code unnecessarily.
6. Use beginner-friendly code and naming conventions.
7. Add meaningful explanatory comments throughout application code, ideally for every executable line wherever practical.
8. Add docstrings to functions and classes.
9. Explain newly introduced technologies and libraries.
10. Write tests for every important feature.
11. Never use mock data for completed integrations.
12. Use environment variables for sensitive credentials.
13. Never commit secrets to GitHub.
14. Keep documentation updated.

## GITHUB RULES

1. Track every small development task using Git.
2. Review the Git diff before committing.
3. Run relevant tests before committing.
4. Commit every independently tested development task.
5. Push successful commits to the configured GitHub repository.
6. Never force-push without my approval.
7. Never overwrite remote changes.
8. Report commit hashes and push status.
9. Never claim a push succeeded without verification.

## LEARNING RULES

I am learning software development while building this project.

Explain:
- What each important file does.
- Why each library is used.
- What each function does.
- How components communicate.
- Why architectural decisions are made.

## SECURITY RULES

- Never expose DNS services publicly.
- Never hardcode credentials.
- Do not perform unauthorized HTTPS interception.
- Do not modify my physical router automatically.
- Protect administrative endpoints.
- Follow secure deployment practices.
