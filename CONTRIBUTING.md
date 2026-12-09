# Contributing

Contributions are welcome as ordinary pull requests. There is no contributor agreement to
sign: what you contribute is licensed like the rest of the repository, AGPL-3.0 for code
and CC BY 4.0 for `spec/`.

The maintainer decides what is merged. A small fix can go straight to a pull request. For
anything larger, and for any change to the protocol, open an issue first so that the
approach is agreed before you write it.

Before you open a pull request:

```
go vet ./... && go test -race ./...
test -z "$(gofmt -l .)"
```

A change to `spec/` must keep both reference implementations and the test vectors in step:

```
cd spec/reference/python && python3 gen_vectors.py && python3 check_cacophony.py
cd ../go && go test ./...
```

The relay must never log or store anything about a user. A change that adds a log line, a
file or a new piece of state needs to say why it is safe; `docs/design.md` lists what the
relay holds and what it logs.

Security problems do not belong in issues or pull requests. See `SECURITY.md`.
