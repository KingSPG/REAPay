## Summary

<!-- Describe what this PR adds, fixes, or improves. -->

## Type of Change

- [ ] New REAPay Python reverse-engineering analyzer / module
- [ ] Universal database adapter / DDL / forensic inspector improvement
- [ ] MCP JSON-RPC 2.0 tool addition or update
- [ ] Web Workbench UI / Express bridge feature
- [ ] Bug fix or security hardening
- [ ] Documentation / GitHub template update

## Verification Checklist

- [ ] `python3 -m unittest discover -s tests -p "test_*.py" -v` passes
- [ ] `npm run lint` (`tsc --noEmit`) passes with zero errors
- [ ] `npm run build` succeeds
- [ ] No hardcoded secrets, API keys, or unsafe deserialization (`pickle.loads`) introduced
- [ ] New code is 100% original Apache-2.0 compatible work
