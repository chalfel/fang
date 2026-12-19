# fang

A PostgreSQL driver for [Rattle](https://github.com/anthropics/rattle), written from the wire protocol up.
It has no dependencies: the protocol, SCRAM-SHA-256 and the hashing it needs are all here.

> **Status: alpha.** It builds with Rattle's compiler with every proof checked, so it is proved memory
> safe, and the build Rattle makes passes the checks against a real PostgreSQL. Its API may still
> change, it has no functional contracts yet, and Rattle itself is a research preview that isn't
> security audited. Its TLS encrypts the connection but doesn't check the server's certificate yet:
> see [TLS](#tls).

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

    // A transaction: it rolls back unless it is committed, an early return included.
    let Ok(mut client) = pool.get().await else { return };
    let Ok(mut transaction) = client.begin().await else { return };
    // A prepared statement, run 1000 times in one round trip.
    let Ok(insert) = transaction.prepare("insert into events (kind) values ($1)").await else { return };
    let mut i = 0;
    while i < 1000 {
        transaction.queue(&insert, &[Some(b"click")]);
        i += 1;
    }
    let results = transaction.flush().await;
    let _ = transaction.commit().await;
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
- **A statement cache.** `execute` keeps the statements it runs prepared, 64 of them by default
  (`Config::statement_cache`), so the same SQL is parsed and planned once per connection. The least
  recently used one goes when the cache is full.
- **Transactions** (`begin`): a guard that commits, rolls back, or rolls back by itself if it is
  dropped. `savepoint` and `rollback_to` nest them.
- **Time limits and cancelling.** `Config::query_timeout` or `set_query_timeout` bounds each
  statement: one that runs over is cancelled on the server and gives `Error::QueryTimeout`, and the
  connection goes on. A `Canceller` stops a statement from another task.
- **`COPY`** in both directions (`copy_in`, `copy_out`), for loading and dumping in bulk.
- **`LISTEN`/`NOTIFY`** (`listen`, `notify`, `notification`): wait for the next notification, with a
  limit or without.
- **Typed values.** `get_i64`, `get_f64`, `get_bool`, `get_str`, `get_bytes` (a `bytea`), `get_uuid`,
  `get_date` and `get_timestamp`, by column number, and `column` finds one by name.
- **TLS 1.3** (`Config::ssl_mode`), on by default when the server has it.
- **A pool** (`Pool`) for the tasks of one thread. Callers wait their turn when every connection is
  in use. A connection that failed, or was left inside a transaction, is closed and not reused, and
  one that died while it sat idle is replaced without the caller noticing. Connections are retired
  after 30 minutes, or 10 idle (`max_lifetime`, `idle_timeout`).

## TLS

`Config::ssl_mode` takes `SslMode::Prefer` (the default: encrypted if the server can), `Require`
(an error if it can't) or `Disable`. `Config::server_name` gives the host name, which hosted
databases need to tell which one is meant. The TLS is [coil's](https://github.com/chalfel/coil#tls):
TLS 1.3 only, so a server limited to 1.2 counts as one that can't.

**The server's certificate isn't checked yet.** These modes mean what libpq's `prefer` and `require`
mean: nobody who only listens can read the connection or the password exchange, but somebody who can
stand between the two ends can pose as the server. SCRAM still refuses a server that doesn't know
the password. There is no `verify-full` yet.

## Testing

```sh
bazel test //:fang_test   # the unit tests, under Rattle
./shim/test.sh            # the same sources under rustc, then examples/smoke against PostgreSQL in Docker
```

The unit tests check the hashing against the RFCs' vectors, SCRAM against RFC 7677's exchange, each
message's bytes, and that no backend bytes can make a reader panic. `examples/smoke` runs about two
hundred checks against a real server: TLS, transactions, `COPY`, notifications, time limits and the
pool among them. The rustc build needs a checkout of coil
beside this one. CI runs both: the rustc build, and Rattle's build with every proof checked, in the
[rattlec](https://github.com/chalfel/rattlec) image.

## Not there yet

Checking the server's certificate (`verify-full`) and client certificates, binary formats, values of
array, numeric and JSON types as anything but their text, names instead of IPv4 addresses, Unix
sockets, MD5 authentication, the replication protocol, and sharing a pool between threads.

## License

Apache-2.0
