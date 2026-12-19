//! End-to-end checks against a real server, which `shim/test.sh` starts:
//! PostgreSQL on 127.0.0.1:55432, with user, password and database `fang`.
//! `FANG_ADDRESS` and `FANG_PORT` name another place.

use coil::{Handle, Runtime};
use fang::{Client, Config, Error, Pool, Rows};

/// The server is on 127.0.0.1:55432, unless `FANG_ADDRESS` and `FANG_PORT` say otherwise.
fn config() -> Config {
    let mut address = [127u8, 0, 0, 1];
    if let Ok(text) = std::env::var("FANG_ADDRESS") {
        let mut i = 0;
        for part in text.split('.') {
            if i < 4 {
                address[i] = part.parse::<u8>().unwrap_or(address[i]);
            }
            i += 1;
        }
    }
    let port = match std::env::var("FANG_PORT") {
        Ok(text) => text.parse::<u16>().unwrap_or(55432),
        Err(_) => 55432,
    };
    Config::new("fang").address(address[0], address[1], address[2], address[3]).port(port).password("fang")
}

fn fail(what: &str, error: &Error) -> ! {
    println!("FAILED {}: {}", what, String::from_utf8_lossy(&error.text()));
    std::process::exit(1)
}

fn ok(what: &str, result: Result<Rows, Error>) -> Rows {
    match result {
        Ok(rows) => rows,
        Err(error) => fail(what, &error),
    }
}

fn check(what: &str, holds: bool) {
    if !holds {
        println!("FAILED {}", what);
        std::process::exit(1);
    }
}

fn code_of(result: Result<Rows, Error>) -> Vec<u8> {
    match result {
        Err(Error::Server(error)) => error.code,
        _ => Vec::new(),
    }
}

fn decimal(mut value: usize) -> Vec<u8> {
    let mut digits = Vec::new();
    loop {
        digits.insert(0, b'0' + (value % 10) as u8);
        value /= 10;
        if value == 0 {
            return digits;
        }
    }
}

async fn checks(handle: Handle) {
    // ---- Connecting
    let mut client = match Client::connect(&handle, &config()).await {
        Ok(client) => client,
        Err(error) => fail("connect", &error),
    };
    check("idle after connecting", client.status == b'I');

    match Client::connect(&handle, &config().password("wrong")).await {
        Err(Error::Server(error)) => check("wrong password is 28P01", error.code == b"28P01"),
        _ => check("wrong password is refused", false),
    }
    match Client::connect(&handle, &config().database("no_such_database")).await {
        Err(Error::Server(error)) => check("unknown database is 3D000", error.code == b"3D000"),
        _ => check("unknown database is refused", false),
    }
    match Client::connect(&handle, &config().port(1)).await {
        Err(Error::Io(_)) => {}
        _ => check("a closed port is an IO error", false),
    }

    // ---- Simple queries
    let rows = ok("select 1", client.query("select 1 as one, 'two' as two, null as three").await);
    check("one row", rows.len() == 1);
    check("three columns", rows.columns().len() == 3);
    check("column names", rows.columns()[0].name == b"one" && rows.columns()[2].name == b"three");
    check("an integer", rows.get_i64(0, 0) == Some(1));
    check("text", rows.get(0, 1) == Some(&b"two"[..]));
    check("a null", rows.get(0, 2).is_none());

    let rows = ok("no rows", client.query("select 1 where false").await);
    check("an empty result", rows.len() == 0 && rows.columns().len() == 1);
    let rows = ok("empty query", client.query("").await);
    check("an empty query has no columns", rows.columns().is_empty());
    let rows = ok("several statements", client.query("select 1; select 2, 3").await);
    check("the last statement's result", rows.get_i64(0, 0) == Some(2) && rows.get_i64(0, 1) == Some(3));

    // ---- Errors leave the connection usable
    check("a syntax error is 42601", code_of(client.query("selec 1").await) == b"42601");
    check("idle after an error", client.status == b'I');
    check("division by zero is 22012", code_of(client.query("select 1/0").await) == b"22012");
    check("an unknown table is 42P01", code_of(client.query("select * from no_such_table").await) == b"42P01");
    check("still working", ok("after errors", client.query("select 7").await).get_i64(0, 0) == Some(7));

    // ---- Parameters
    ok("create", client.query("create temp table people (id int primary key, name text, age int)").await);
    let rows = ok(
        "insert",
        client.execute("insert into people values ($1, $2, $3)", &[Some(b"1"), Some(b"Ana"), Some(b"31")]).await,
    );
    check("one row inserted", rows.affected == 1);
    ok("insert a null", client.execute("insert into people values ($1, $2, $3)", &[Some(b"2"), Some(b"Bo"), None]).await);
    let hostile: &[u8] = b"Robert'); drop table people; --";
    ok("insert hostile text", client.execute("insert into people values ($1, $2, $3)", &[Some(b"3"), Some(hostile), Some(b"9")]).await);

    let rows = ok("select back", client.execute("select id, name, age from people where id >= $1 order by id", &[Some(b"1")]).await);
    check("three people", rows.len() == 3);
    check("Ana", rows.get(0, 1) == Some(&b"Ana"[..]) && rows.get_i64(0, 2) == Some(31));
    check("a stored null", rows.get(1, 2).is_none());
    check("hostile text is only text", rows.get(2, 1) == Some(hostile));
    check("a duplicate key is 23505", code_of(client.execute("insert into people values ($1, 'x', 1)", &[Some(b"1")]).await) == b"23505");
    check("a bad parameter is 22P02", code_of(client.execute("select $1::int", &[Some(b"abc")]).await) == b"22P02");
    check("too few parameters is 08P01", code_of(client.execute("select $1::int, $2::int", &[Some(b"1")]).await) == b"08P01");
    let rows = ok("update", client.execute("update people set age = age + 1 where age is not null", &[]).await);
    check("two rows updated", rows.affected == 2);

    // ---- Types, as text
    let rows = ok("types", client.query("select true, false, 1.5::float8, 'a\"b'::text, '\\x00ff'::bytea, 9223372036854775807::bigint, -5").await);
    check("booleans", rows.get_bool(0, 0) == Some(true) && rows.get_bool(0, 1) == Some(false));
    check("a float", rows.get(0, 2) == Some(&b"1.5"[..]));
    check("a quote", rows.get(0, 3) == Some(&b"a\"b"[..]));
    check("bytes as hex", rows.get(0, 4) == Some(&b"\\x00ff"[..]));
    check("a wide integer isn't guessed", rows.get(0, 5) == Some(&b"9223372036854775807"[..]));
    check("a negative", rows.get_i64(0, 6) == Some(-5));
    let rows = ok("unicode", client.execute("select $1::text, length($1)", &[Some("ação ✓".as_bytes())]).await);
    check("unicode round trips", rows.get(0, 0) == Some("ação ✓".as_bytes()) && rows.get_i64(0, 1) == Some(6));

    // ---- Large results
    let rows = ok("many rows", client.query("select n, n * 2 from generate_series(1, 100000) n").await);
    check("100000 rows", rows.len() == 100_000);
    check("the last row", rows.get_i64(99_999, 0) == Some(100_000) && rows.get_i64(99_999, 1) == Some(200_000));
    let rows = ok("a large value", client.query("select repeat('x', 5000000)").await);
    check("5 MB in one value", rows.get(0, 0).map(|value| value.len()) == Some(5_000_000));
    let big = vec![b'y'; 3_000_000];
    let rows = ok("a large parameter", client.execute("select length($1::text), md5($1::text)", &[Some(&big)]).await);
    check("3 MB in one parameter", rows.get_i64(0, 0) == Some(3_000_000));

    // ---- Transactions
    ok("begin", client.query("begin").await);
    check("in a transaction", client.status == b'T');
    check("an error inside it", code_of(client.query("select 1/0").await) == b"22012");
    check("a failed transaction", client.status == b'E');
    check("refused until rollback", code_of(client.query("select 1").await) == b"25P02");
    ok("rollback", client.query("rollback").await);
    check("idle again", client.status == b'I');
    ok("begin", client.query("begin").await);
    ok("delete", client.query("delete from people").await);
    ok("rollback", client.query("rollback").await);
    check("rolled back", ok("count", client.query("select count(*) from people").await).get_i64(0, 0) == Some(3));

    // ---- Prepared statements and the pipeline
    let add = match client.prepare("select $1::int + $2::int").await {
        Ok(statement) => statement,
        Err(error) => fail("prepare", &error),
    };
    check("a prepared run", ok("run", client.run(&add, &[Some(b"2"), Some(b"40")]).await).get_i64(0, 0) == Some(42));
    check("a run again", ok("run", client.run(&add, &[Some(b"-2"), Some(b"1")]).await).get_i64(0, 0) == Some(-1));
    match client.prepare("selec nonsense").await {
        Err(Error::Server(error)) => check("a bad prepare is 42601", error.code == b"42601"),
        _ => check("a bad prepare is refused", false),
    }

    let count = 10_000;
    let mut i = 0;
    while i < count {
        let number = decimal(i);
        client.queue(&add, &[Some(&number), Some(b"1")]);
        i += 1;
    }
    let results = match client.flush().await {
        Ok(results) => results,
        Err(error) => fail("flush", &error),
    };
    check("every result came back", results.len() == count);
    let mut i = 0;
    for result in results {
        check("pipeline order", ok("pipelined", result).get_i64(0, 0) == Some(i as i64 + 1));
        i += 1;
    }

    // One failure in a pipeline doesn't spoil the rest.
    client.queue(&add, &[Some(b"1"), Some(b"1")]);
    client.queue(&add, &[Some(b"x"), Some(b"1")]);
    client.queue(&add, &[Some(b"2"), Some(b"2")]);
    let results = match client.flush().await {
        Ok(results) => results,
        Err(error) => fail("flush with an error", &error),
    };
    let mut outcomes = Vec::new();
    for result in results {
        outcomes.push(match result {
            Ok(rows) => rows.get_i64(0, 0).unwrap_or(-1),
            Err(_) => -100,
        });
    }
    check("an error is isolated", outcomes == [2, -100, 4]);
    check("an empty flush", client.flush().await.map(|results| results.len()).unwrap_or(1) == 0);

    // A queued run is sent before a later plain query.
    client.queue(&add, &[Some(b"5"), Some(b"5")]);
    check("a query after a queue", ok("query", client.query("select 99").await).get_i64(0, 0) == Some(99));

    // ---- Two connections don't see each other's temporary tables
    let mut other = match Client::connect(&handle, &config()).await {
        Ok(client) => client,
        Err(error) => fail("second connect", &error),
    };
    check("another session", code_of(other.query("select * from people").await) == b"42P01");
    other.close().await;

    // ---- The server going away is an error, not a hang
    check("terminated is 57P01", code_of(client.query("select pg_terminate_backend(pg_backend_pid())").await) == b"57P01");
    match client.query("select 1").await {
        Err(Error::Closed) | Err(Error::Io(_)) => {}
        _ => check("a dead connection is reported", false),
    }

    // ---- The pool
    let pool = Pool::new(&handle, config(), 3);
    check("a pool opens nothing until asked", pool.idle() == 0);
    check("a pooled query", ok("pool", pool.query("select 41 + 1").await).get_i64(0, 0) == Some(42));
    check("its connection went back", pool.idle() == 1);
    let rows = ok("pooled parameters", pool.execute("select $1::int * 2", &[Some(b"21")]).await);
    check("a pooled execute", rows.get_i64(0, 0) == Some(42));
    check("the same connection again", pool.idle() == 1);

    // Thirty queries of 50 ms each, three at a time, take about half a second.
    let started = std::time::Instant::now();
    let mut tasks = Vec::new();
    let mut i = 0;
    while i < 30 {
        let pool = pool.clone();
        tasks.push(handle.spawn(async move {
            match pool.query("select pg_backend_pid() from pg_sleep(0.05)").await {
                Ok(rows) => rows.get_i64(0, 0).unwrap_or(0),
                Err(_) => 0,
            }
        }));
        i += 1;
    }
    let mut backends: Vec<i64> = Vec::new();
    for task in tasks {
        let backend = task.await;
        check("every pooled query answers", backend != 0);
        if !backends.contains(&backend) {
            backends.push(backend);
        }
    }
    let took = started.elapsed().as_millis();
    check("a pool never opens more than its size", backends.len() == 3 && pool.idle() == 3);
    check("pooled queries run side by side", took >= 450 && took < 1400);

    // A lease that is dropped inside a transaction is closed, not reused.
    {
        let mut lease = match pool.get().await {
            Ok(lease) => lease,
            Err(error) => fail("lease", &error),
        };
        ok("begin on a lease", lease.query("begin").await);
        check("a lease is out of the pool", pool.idle() == 2);
    }
    check("an open transaction doesn't go back", pool.idle() == 2);
    {
        let mut lease = match pool.get().await {
            Ok(lease) => lease,
            Err(error) => fail("lease", &error),
        };
        ok("a lease", lease.query("select 1").await);
    }
    check("an idle lease goes back", pool.idle() == 2);

    // Connections that died while they sat in the pool are replaced.
    let mut killer = match Client::connect(&handle, &config()).await {
        Ok(client) => client,
        Err(error) => fail("killer connect", &error),
    };
    ok("kill the others", killer.query("select pg_terminate_backend(pid) from pg_stat_activity where pid <> pg_backend_pid() and usename = 'fang'").await);
    handle.sleep(std::time::Duration::from_millis(100)).await;
    check("a dead pooled connection is replaced", ok("after a kill", pool.query("select 5").await).get_i64(0, 0) == Some(5));
    check("the other dead ones are dropped", pool.idle() == 1);
    check("and the pool works on", ok("again", pool.query("select 6").await).get_i64(0, 0) == Some(6));
    killer.close().await;

    // A server that never answers is given up on.
    let slow = config().address(10, 255, 255, 1).connect_timeout(std::time::Duration::from_millis(200));
    let started = std::time::Instant::now();
    match Client::connect(&handle, &slow).await {
        Err(Error::Timeout) | Err(Error::Io(_)) => {}
        _ => check("an unreachable server is an error", false),
    }
    check("connecting gives up in time", started.elapsed().as_millis() < 2000);

    println!("ok");
}

fn main() {
    let runtime = match Runtime::new() {
        Ok(runtime) => runtime,
        Err(_) => {
            println!("FAILED no runtime");
            std::process::exit(1)
        }
    };
    runtime.block_on(checks(runtime.handle()));
}
