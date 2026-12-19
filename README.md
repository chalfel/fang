# fang

A PostgreSQL driver for [Rattle](https://github.com/anthropics/rattle), written from the wire protocol up.
It has no dependencies: the protocol, SCRAM-SHA-256 and the hashing it needs are all here.

> **Status: alpha.** It builds with Rattle's compiler with every proof checked, so it is proved memory
> safe, and the build Rattle makes passes the checks against a real PostgreSQL. Its API may still
> change, it has no functional contracts yet, and Rattle itself is a research preview that isn't
> security audited. It has no TLS: keep it on a network you trust.

It runs on the [coil](https://github.com/chalfel/coil) runtime, so a query that is under way doesn't
block its thread.

```rust
use coil::{Handle, Runtime};
use fang::{Config, Pool};

async fn work(handle: Handle) {
    let config = Config::new("app").password("secret").database("shop");
    // At most 4 connections, opened as they are needed. Tasks share them.
    let pool = Pool::new(&handle, config, 4);

    // Parameters are sent apart from the SQL, so they can't inject anything.
    let Ok(rows) = pool.execute("select id, name from people where age > $1", &[Some(b"30")]).await else { return };
    let mut row = 0;
    while row < rows.len() {
        let id = rows.get_i64(row, 0);
        let name = rows.get(row, 1); // `None` for a null
        row += 1;
    }

    // One connection for several calls, as for a transaction.
    let Ok(mut client) = pool.get().await else { return };
    let _ = client.query("begin").await;
    // A prepared statement, run 1000 times in one round trip.
    let Ok(insert) = client.prepare("insert into events (kind) values ($1)").await else { return };
    let mut i = 0;
    while i < 1000 {
        client.queue(&insert, &[Some(b"click")]);
        i += 1;
    }
    let results = client.flush().await;
    let _ = client.query("commit").await;
}

fn main() {
    let Ok(runtime) = Runtime::new() else { return };
    runtime.block_on(work(runtime.handle()));
}
```

In a [venom](https://github.com/chalfel/venom) server, each thread keeps a `Pool` as its state:
[venom-todo](https://github.com/chalfel/venom-todo) shows how.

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
- **A pool** (`Pool`) for the tasks of one thread. Callers wait their turn when every connection is
  in use. A connection that failed, or was left inside a transaction, is closed and not reused, and
  one that died while it sat idle is replaced without the caller noticing.

## Layout

| File | Contents |
|---|---|
| `src/protocol.rs` | The wire protocol with no IO: message writers, a framer and readers |
| `src/crypto.rs` | SHA-256, HMAC, PBKDF2 and base64 |
| `src/scram.rs` | The client's side of SCRAM-SHA-256 |
| `src/client.rs` | A connection over coil's TCP |
| `src/pool.rs` | The pool |

`protocol.rs` and `scram.rs` do no IO, so they can be driven by something other than coil.

## Testing

```sh
bazel test //:fang_test   # the unit tests, under Rattle
./shim/test.sh            # the same sources under rustc, then examples/smoke against PostgreSQL in Docker
```

The unit tests check the hashing against the RFCs' vectors, SCRAM against RFC 7677's exchange, each
message's bytes, and that no backend bytes can make a reader panic. `examples/smoke` runs about a
hundred checks against a real server, the pool's among them. The rustc build needs a checkout of coil
beside this one. CI runs both: the rustc build, and Rattle's build with every proof checked, in the
[rattlec](https://github.com/chalfel/rattlec) image.

## Not there yet

TLS, binary formats, `COPY`, `LISTEN`/`NOTIFY`, cancelling a query, a time limit on a query, names
instead of IPv4 addresses, Unix sockets, MD5 authentication, and sharing a pool between threads.

## License

Apache-2.0
