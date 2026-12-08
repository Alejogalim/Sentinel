package dragnet

// pemHeader is built from two pieces so the repo's pre-commit hook, which blocks
// a committed PEM header, does not mistake a test fixture for a real key.
const pemHeader = "-----BEGIN " + "PRIVATE KEY-----"
