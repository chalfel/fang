# fang

A PostgreSQL driver for [Rattle](https://github.com/anthropics/rattle), written from the wire protocol up.
It has no dependencies: the protocol, SCRAM-SHA-256 and the hashing it needs are all here.

> **Status: early, but real.** It builds with Rattle's compiler with every proof checked, so it is
> proved memory safe, and the build Rattle makes passes the checks against a real PostgreSQL. It has no
> functional contracts yet, and Rattle itself is a research preview that isn't security audited.

```rust
use fang::{Client, Config};

fn main() {
    let config = Config::new("app").password("secret").database("shop");
    let Ok(mut client) = Client::connect(&config) else { return };

    // Parameters are sent apart from the SQL, so they can't inject anything.
    let Ok(rows) = client.execute("select id, name from people where age > $1", &[Some(b"30")]) else { return };
    let mut row = 0;
    while row < rows.len() {
        let id = rows.get_i64(row, 0);
        let name = rows.get(row, 1); // `None` for a null
        row += 1;
    }

    // A prepared statement, run 1000 times in one round trip.
    let Ok(insert) = client.prepare("insert into events (kind) values ($1)") else { return };
    let mut i = 0;
    while i < 1000 {
        client.queue(&insert, &[Some(b"click")]);
        i += 1;
    }
    let results = client.flush();
}
```

## What it does

- **Authentication** by SCRAM-SHA-256, which is PostgreSQL's default, and by a clear-text password or
  trust. The server has to prove that it knows the password too, or the connection is refused.
- **Simple queries** (`query`), and **parameters** through the extended protocol (`execute`).
- **Prepared statements** (`prepare`, `run`), parsed and planned once.
- **Pipelining** (`queue`, `flush`): any number of runs go out in one write and come back in order.
  Each has its own `Sync`, so one that fails doesn't spoil the others.
- **Results in one buffer.** A `Rows` keeps every value in a single allocation, in text format, and
  gives slices of it.
- **Errors keep the connection.** A refused statement gives the server's SQLSTATE and message, and the
  next call works.

## Layout

| File | Contents |
|---|---|
| `src/protocol.rs` | The wire protocol with no IO: message writers, a framer and readers |
| `src/crypto.rs` | SHA-256, HMAC, PBKDF2 and base64 |
| `src/scram.rs` | The client's side of SCRAM-SHA-256 |
| `src/client.rs` | A blocking connection over raw system calls |

`protocol.rs` and `scram.rs` do no IO, so an event loop can drive them without the blocking client.
That is the plan for using this from [venom](https://github.com/chalfel/venom).

## Testing

```sh
bazel test //:fang_test   # the unit tests, under Rattle
./shim/test.sh            # the same sources under rustc, then examples/smoke against PostgreSQL in Docker
```

The unit tests check the hashing against the RFCs' vectors, SCRAM against RFC 7677's exchange, each
message's bytes, and that no backend bytes can make a reader panic. `examples/smoke` runs about eighty
checks against a real server.

## Not there yet

TLS, binary formats, `COPY`, `LISTEN`/`NOTIFY`, cancellation, names instead of IPv4 addresses, Unix
sockets, MD5 authentication, a pool, and a non-blocking client.

## License

Apache-2.0
