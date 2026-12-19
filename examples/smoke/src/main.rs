//! End-to-end checks against a real server, which `shim/test.sh` starts:
//! PostgreSQL on 127.0.0.1:55432, with user, password and database `fang`.
//! `FANG_ADDRESS` and `FANG_PORT` name another place.

use coil::{Handle, Runtime};
use fang::{Client, Config, Error, Pool, Rows, SslMode};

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
    // ---- TLS, which the server is told to turn on. It needs a certificate:
    // the Debian image of PostgreSQL comes with one.
    let mut admin = match Client::connect(&handle, &config().ssl_mode(SslMode::Disable)).await {
        Ok(client) => client,
        Err(error) => fail("connect without TLS", &error),
    };
    check("a connection without TLS", !admin.is_encrypted());
    if ok("show ssl", admin.query("show ssl").await).get_str(0, 0) != Some("on") {
        ok("certificate", admin.query("alter system set ssl_cert_file = '/etc/ssl/certs/ssl-cert-snakeoil.pem'").await);
        ok("key", admin.query("alter system set ssl_key_file = '/etc/ssl/private/ssl-cert-snakeoil.key'").await);
        ok("ssl on", admin.query("alter system set ssl = on").await);
        ok("reload", admin.query("select pg_reload_conf()").await);
        handle.sleep(std::time::Duration::from_millis(500)).await;
    }
    check("the server has TLS on", ok("show ssl", admin.query("show ssl").await).get_str(0, 0) == Some("on"));
    let mut secure = match Client::connect(&handle, &config().ssl_mode(SslMode::Require).server_name("localhost")).await {
        Ok(client) => client,
        Err(error) => fail("connect with TLS", &error),
    };
    check("a connection with TLS", secure.is_encrypted());
    let rows = ok("pg_stat_ssl", secure.query("select ssl, version, cipher from pg_stat_ssl where pid = pg_backend_pid()").await);
    check("the server sees TLS 1.3", rows.get_bool(0, 0) == Some(true) && rows.get_str(0, 1) == Some("TLSv1.3"));
    check("with the one cipher suite", rows.get_str(0, 2) == Some("TLS_CHACHA20_POLY1305_SHA256"));
    let rows = ok("pg_stat_ssl", admin.query("select ssl from pg_stat_ssl where pid = pg_backend_pid()").await);
    check("and the other one bare", rows.get_bool(0, 0) == Some(false));
    // Enough rows to fill many records each way.
    let rows = ok("a large result over TLS", secure.query("select i, repeat('x', 100) from generate_series(1, 50000) as i").await);
    check("every row arrived", rows.len() == 50000 && rows.get_i64(49999, 0) == Some(50000));
    let long = "y".repeat(300_000);
    let rows = ok("a large parameter over TLS", secure.execute("select length($1), md5($1)", &[Some(long.as_bytes())]).await);
    check("every byte arrived", rows.get_i64(0, 0) == Some(300_000));
    let rows = ok("the same without TLS", admin.execute("select length($1), md5($1)", &[Some(long.as_bytes())]).await);
    check("and they were the same bytes", rows.get(0, 1).is_some() && rows.get(0, 1) == ok("again", secure.execute("select length($1), md5($1)", &[Some(long.as_bytes())]).await).get(0, 1));
    // A statement that runs too long is cancelled over TLS too.
    secure.set_query_timeout(Some(std::time::Duration::from_millis(200)));
    match secure.query("select pg_sleep(10)").await {
        Err(Error::QueryTimeout) => {}
        _ => check("a slow statement over TLS times out", false),
    }
    secure.set_query_timeout(None);
    check("and the connection goes on", ok("after", secure.query("select 1").await).get_i64(0, 0) == Some(1));
    secure.close().await;
    let preferred = match Client::connect(&handle, &config()).await {
        Ok(client) => client,
        Err(error) => fail("connect by default", &error),
    };
    check("the default takes TLS when it is there", preferred.is_encrypted());
    preferred.close().await;
    admin.close().await;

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

    // ---- Typed values
    let mut client = match Client::connect(&handle, &config()).await {
        Ok(client) => client,
        Err(error) => fail("connect again", &error),
    };
    check("the server's process is known", client.pid() != 0);
    let rows = ok(
        "typed",
        client
            .query("select 1.5::float8 as f, 'NaN'::float8, 1e300::float8, 12.25::numeric, 'a\\000b'::bytea as b, 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid, date '2024-02-29', timestamp '2024-02-29 12:34:56.789', timestamptz '2024-02-29 12:34:56+00' at time zone 'UTC', date '1969-12-31', null::float8, 'x'::text, '{\"a\": 1}'::jsonb")
            .await,
    );
    check("a float", rows.get_f64(0, 0) == Some(1.5));
    check("not a number", rows.get_f64(0, 1).map(|value| value.is_nan()) == Some(true));
    check("a large float", rows.get_f64(0, 2) == Some(1e300));
    check("a numeric", rows.get_f64(0, 3) == Some(12.25));
    check("bytes", rows.get_bytes(0, 4) == Some(vec![b'a', 0, b'b']));
    check("a uuid", rows.get_uuid(0, 5) == Some([0xa0, 0xee, 0xbc, 0x99, 0x9c, 0x0b, 0x4e, 0xf8, 0xbb, 0x6d, 0x6b, 0xb9, 0xbd, 0x38, 0x0a, 0x11]));
    check("a date", rows.get_date(0, 6) == Some(19782));
    check("a timestamp", rows.get_timestamp(0, 7) == Some(1709210096789000));
    check("a timestamp at a zone", rows.get_timestamp(0, 8) == Some(1709210096000000));
    check("a date before 1970", rows.get_date(0, 9) == Some(-1));
    check("a null float", rows.get_f64(0, 10).is_none());
    check("text isn't a float", rows.get_f64(0, 11).is_none() && rows.get_str(0, 11) == Some("x"));
    check("json as text", rows.get_str(0, 12) == Some("{\"a\": 1}"));
    check("columns by name", rows.column("f") == Some(0) && rows.column("b") == Some(4) && rows.column("nope").is_none());
    ok("zone", client.query("set time zone 'America/Sao_Paulo'").await);
    let rows = ok("zoned", client.query("select timestamptz '2024-02-29 12:34:56.5+00', timestamptz 'infinity'").await);
    check("the server writes the zone's offset", rows.get(0, 0) == Some(&b"2024-02-29 09:34:56.5-03"[..]));
    check("which is read back to UTC", rows.get_timestamp(0, 0) == Some(1709210096500000));
    check("infinity is no timestamp", rows.get_timestamp(0, 1).is_none());
    ok("zone", client.query("set time zone 'UTC'").await);
    let rows = ok("command", client.query("create temp table things (id int primary key, name text)").await);
    check("the command's tag", rows.command == b"CREATE TABLE");
    let rows = ok("command", client.query("insert into things values (1, 'one'), (2, 'two')").await);
    check("an insert's tag and count", rows.command == b"INSERT" && rows.affected == 2);

    // ---- Transactions
    {
        let mut transaction = match client.begin().await {
            Ok(transaction) => transaction,
            Err(error) => fail("begin", &error),
        };
        check("inside a transaction", transaction.status == b'T');
        ok("insert in a transaction", transaction.execute("insert into things values ($1, $2)", &[Some(b"3"), Some(b"three")]).await);
        if let Err(error) = transaction.commit().await {
            fail("commit", &error);
        }
    }
    check("idle after a commit", client.status == b'I');
    check("the commit holds", ok("count", client.query("select count(*) from things").await).get_i64(0, 0) == Some(3));
    {
        let mut transaction = match client.begin().await {
            Ok(transaction) => transaction,
            Err(error) => fail("begin", &error),
        };
        ok("delete in a transaction", transaction.query("delete from things").await);
        if let Err(error) = transaction.rollback().await {
            fail("rollback", &error);
        }
    }
    check("a rollback undoes", ok("count", client.query("select count(*) from things").await).get_i64(0, 0) == Some(3));
    {
        let mut transaction = match client.begin().await {
            Ok(transaction) => transaction,
            Err(error) => fail("begin", &error),
        };
        ok("delete in a dropped transaction", transaction.query("delete from things").await);
    }
    check("a dropped transaction is still open", client.status == b'T' && !client.is_idle());
    check("and is rolled back by the next call", ok("count", client.query("select count(*) from things").await).get_i64(0, 0) == Some(3));
    check("idle after that", client.status == b'I' && client.is_idle());
    {
        let mut transaction = match client.begin().await {
            Ok(transaction) => transaction,
            Err(error) => fail("begin", &error),
        };
        ok("insert before a savepoint", transaction.query("insert into things values (4, 'four')").await);
        if let Err(error) = transaction.savepoint("here \"quoted\"").await {
            fail("savepoint", &error);
        }
        check("a failure inside", code_of(transaction.query("insert into things values (4, 'again')").await) == b"23505");
        check("fails the transaction", transaction.status == b'E');
        check("and what follows", code_of(transaction.query("select 1").await) == b"25P02");
        if let Err(error) = transaction.rollback_to("here \"quoted\"").await {
            fail("rollback to", &error);
        }
        check("a savepoint clears the failure", transaction.status == b'T');
        if let Err(error) = transaction.commit().await {
            fail("commit after a savepoint", &error);
        }
    }
    check("what came before the savepoint holds", ok("count", client.query("select count(*) from things").await).get_i64(0, 0) == Some(4));
    {
        let mut transaction = match client.begin().await {
            Ok(transaction) => transaction,
            Err(error) => fail("begin", &error),
        };
        ok("insert", transaction.query("insert into things values (5, 'five')").await);
        check("a failure", code_of(transaction.query("select 1/0").await) == b"22012");
        match transaction.commit().await {
            Err(Error::RolledBack) => {}
            _ => check("committing a failed transaction says that it rolled back", false),
        }
    }
    check("idle after a failed commit", client.status == b'I');
    check("and nothing of it holds", ok("count", client.query("select count(*) from things").await).get_i64(0, 0) == Some(4));

    // ---- The statement cache
    let prepared = "select count(*) from pg_prepared_statements";
    let before = ok("prepared", client.query(prepared).await).get_i64(0, 0).unwrap_or(-1);
    let mut i = 0;
    while i < 5 {
        let rows = ok("a kept statement", client.execute("select name from things where id = $1", &[Some(b"2")]).await);
        check("a kept statement answers", rows.get(0, 0) == Some(&b"two"[..]));
        i += 1;
    }
    let after = ok("prepared", client.query(prepared).await).get_i64(0, 0).unwrap_or(-1);
    check("five runs prepare once", after == before + 1);
    // A statement that fails to run is prepared all the same, and kept.
    check("a failing run", code_of(client.execute("insert into things values ($1, 'dup')", &[Some(b"1")]).await) == b"23505");
    check("a failing run again", code_of(client.execute("insert into things values ($1, 'dup')", &[Some(b"1")]).await) == b"23505");
    check("is kept once", ok("prepared", client.query(prepared).await).get_i64(0, 0) == Some(before + 2));
    // One that fails to parse isn't.
    let kept = client.cached_statements();
    check("a syntax error", code_of(client.execute("selec $1", &[Some(b"1")]).await) == b"42601");
    check("keeps nothing", client.cached_statements() == kept);
    // A change of the table under a kept statement.
    let rows = ok("star", client.execute("select * from things where id = $1", &[Some(b"1")]).await);
    check("two columns", rows.columns().len() == 2);
    ok("alter", client.query("alter table things add column extra int").await);
    let rows = ok("star after an alter", client.execute("select * from things where id = $1", &[Some(b"1")]).await);
    check("a kept statement survives a changed table", rows.columns().len() == 3);
    // Statements freed behind its back.
    ok("deallocate", client.query("deallocate all").await);
    let rows = ok("after deallocate", client.execute("select name from things where id = $1", &[Some(b"1")]).await);
    check("a freed statement is prepared again", rows.get(0, 0) == Some(&b"one"[..]));
    // A small cache frees what it pushes out.
    let mut small = match Client::connect(&handle, &config().statement_cache(2)).await {
        Ok(client) => client,
        Err(error) => fail("connect with a small cache", &error),
    };
    for sql in ["select $1::int + 1", "select $1::int + 2", "select $1::int + 3", "select $1::int + 4", "select $1::int + 1"] {
        ok("a small cache", small.execute(sql, &[Some(b"1")]).await);
    }
    check("the cache holds its size", small.cached_statements() == 2);
    ok("flush the frees", small.execute("select $1::int + 1", &[Some(b"1")]).await);
    check("and the server holds no more", ok("prepared", small.query(prepared).await).get_i64(0, 0) == Some(2));
    let mut none = match Client::connect(&handle, &config().statement_cache(0)).await {
        Ok(client) => client,
        Err(error) => fail("connect with no cache", &error),
    };
    ok("no cache", none.execute("select $1::int", &[Some(b"1")]).await);
    ok("no cache", none.execute("select $1::int", &[Some(b"1")]).await);
    check("no cache prepares nothing", ok("prepared", none.query(prepared).await).get_i64(0, 0) == Some(0));
    none.close().await;

    // ---- COPY
    ok("create", client.query("create temp table loaded (id int, name text)").await);
    match client.copy_in("copy loaded from stdin", b"1\tone\n2\ttwo\n3\t\\N\n").await {
        Ok(count) => check("three rows copied in", count == 3),
        Err(error) => fail("copy in", &error),
    }
    let rows = ok("loaded", client.query("select count(*), count(name) from loaded").await);
    check("the rows are there", rows.get_i64(0, 0) == Some(3) && rows.get_i64(0, 1) == Some(2));
    let mut big = Vec::new();
    let mut i = 0;
    while i < 50000 {
        big.extend_from_slice(decimal(i).as_slice());
        big.extend_from_slice(b"\tname of a row that is long enough to fill several messages\n");
        i += 1;
    }
    match client.copy_in("copy loaded from stdin", &big).await {
        Ok(count) => check("fifty thousand rows copied in", count == 50000),
        Err(error) => fail("a large copy in", &error),
    }
    match client.copy_out("copy (select id, name from loaded where id < 3 and name not like 'name%' order by id) to stdout").await {
        Ok(data) => check("rows copied out", data == b"1\tone\n2\ttwo\n"),
        Err(error) => fail("copy out", &error),
    }
    match client.copy_out("copy loaded to stdout with (format csv)").await {
        Ok(data) => check("a large copy out", data.len() > 3_000_000 && data.starts_with(b"1,one\n")),
        Err(error) => fail("a large copy out", &error),
    }
    match client.copy_in("copy loaded from stdin", b"not a number\tx\n").await {
        Err(Error::Server(error)) => check("bad data is 22P02", error.code == b"22P02"),
        _ => check("bad data is refused", false),
    }
    // A call that carries no data refuses a COPY, and the connection goes on.
    check("a copy through query is 57014", code_of(client.query("copy loaded from stdin").await) == b"57014");
    check("still working after copies", ok("after copies", client.query("select 8").await).get_i64(0, 0) == Some(8));

    // ---- LISTEN and NOTIFY
    let mut listener = match Client::connect(&handle, &config()).await {
        Ok(client) => client,
        Err(error) => fail("listener connect", &error),
    };
    if let Err(error) = listener.listen("fang \"news\"").await {
        fail("listen", &error);
    }
    match listener.notification(Some(std::time::Duration::from_millis(50))).await {
        Ok(None) => {}
        _ => check("no notification yet", false),
    }
    if let Err(error) = client.notify("fang \"news\"", "first").await {
        fail("notify", &error);
    }
    match listener.notification(Some(std::time::Duration::from_secs(5))).await {
        Ok(Some(notification)) => {
            check("the channel", notification.channel == b"fang \"news\"");
            check("the payload", notification.payload == b"first");
            check("the sender", notification.pid == client.pid());
        }
        _ => check("a notification arrives", false),
    }
    // One that arrives while the listener runs a query is kept for later.
    ok("notify", client.query("notify \"fang \"\"news\"\"\", 'second'; notify \"fang \"\"news\"\"\", 'third'").await);
    handle.sleep(std::time::Duration::from_millis(50)).await;
    check("the listener still queries", ok("listener query", listener.query("select 9").await).get_i64(0, 0) == Some(9));
    match listener.notification(None).await {
        Ok(Some(notification)) => check("the second, kept", notification.payload == b"second"),
        _ => check("a kept notification", false),
    }
    let kept = listener.take_notifications();
    check("the third, taken", kept.len() == 1 && kept[0].payload == b"third");
    // A task that waits is woken by a notification sent later.
    let waiting = handle.spawn(async move {
        let got = match listener.notification(Some(std::time::Duration::from_secs(5))).await {
            Ok(Some(notification)) => notification.payload,
            _ => Vec::new(),
        };
        listener.close().await;
        got
    });
    handle.sleep(std::time::Duration::from_millis(50)).await;
    if let Err(error) = client.notify("fang \"news\"", "late").await {
        fail("notify", &error);
    }
    check("a waiting task gets it", waiting.await == b"late");

    // ---- Timeouts and cancelling
    let mut timed = match Client::connect(&handle, &config().query_timeout(std::time::Duration::from_millis(200))).await {
        Ok(client) => client,
        Err(error) => fail("timed connect", &error),
    };
    check("a quick statement passes", ok("quick", timed.query("select 1").await).get_i64(0, 0) == Some(1));
    let started = std::time::Instant::now();
    match timed.query("select pg_sleep(10)").await {
        Err(Error::QueryTimeout) => {}
        _ => check("a slow statement times out", false),
    }
    let took = started.elapsed().as_millis();
    check("in about the limit", took >= 190 && took < 1500);
    check("the connection survives a timeout", !timed.is_broken() && timed.is_idle());
    check("and answers", ok("after a timeout", timed.query("select 2").await).get_i64(0, 0) == Some(2));
    match timed.execute("select pg_sleep($1::int)", &[Some(b"10")]).await {
        Err(Error::QueryTimeout) => {}
        _ => check("a slow statement with parameters times out", false),
    }
    check("and answers again", ok("after a timeout", timed.execute("select $1::int", &[Some(b"3")]).await).get_i64(0, 0) == Some(3));
    {
        let mut transaction = match timed.begin().await {
            Ok(transaction) => transaction,
            Err(error) => fail("begin", &error),
        };
        match transaction.query("select pg_sleep(10)").await {
            Err(Error::QueryTimeout) => {}
            _ => check("a slow statement in a transaction times out", false),
        }
        check("which fails the transaction", transaction.status == b'E');
    }
    check("and works after it", ok("after", timed.query("select 4").await).get_i64(0, 0) == Some(4));
    timed.set_query_timeout(None);
    check("no limit, no timeout", ok("no limit", timed.query("select 5 from pg_sleep(0.4)").await).get_i64(0, 0) == Some(5));
    // Another task cancels a statement.
    let canceller = timed.canceller();
    let other = handle.clone();
    let cancelling = handle.spawn(async move {
        other.sleep(std::time::Duration::from_millis(100)).await;
        canceller.cancel().await.is_ok()
    });
    let started = std::time::Instant::now();
    check("a cancelled statement is 57014", code_of(timed.query("select pg_sleep(10)").await) == b"57014");
    check("it stopped early", started.elapsed().as_millis() < 2000);
    check("the cancel was sent", cancelling.await);
    check("and the connection goes on", ok("after a cancel", timed.query("select 6").await).get_i64(0, 0) == Some(6));
    timed.close().await;

    // ---- The pool's limits on age
    let aged = Pool::new(&handle, config(), 2).max_lifetime(std::time::Duration::from_millis(150));
    let first = ok("aged", aged.query("select pg_backend_pid()").await).get_i64(0, 0);
    check("a young connection is reused", ok("aged", aged.query("select pg_backend_pid()").await).get_i64(0, 0) == first);
    handle.sleep(std::time::Duration::from_millis(200)).await;
    check("an old one is replaced", ok("aged", aged.query("select pg_backend_pid()").await).get_i64(0, 0) != first);
    let rested = Pool::new(&handle, config(), 2).idle_timeout(std::time::Duration::from_millis(150));
    let first = ok("rested", rested.query("select pg_backend_pid()").await).get_i64(0, 0);
    handle.sleep(std::time::Duration::from_millis(50)).await;
    check("a connection in use stays", ok("rested", rested.query("select pg_backend_pid()").await).get_i64(0, 0) == first);
    handle.sleep(std::time::Duration::from_millis(200)).await;
    check("one that sat too long is replaced", ok("rested", rested.query("select pg_backend_pid()").await).get_i64(0, 0) != first);
    {
        let mut lease = match pool.get().await {
            Ok(lease) => lease,
            Err(error) => fail("lease", &error),
        };
        let mut transaction = match lease.begin().await {
            Ok(transaction) => transaction,
            Err(error) => fail("begin on a lease", &error),
        };
        check("a transaction on a lease", ok("in it", transaction.query("select 7").await).get_i64(0, 0) == Some(7));
        if let Err(error) = transaction.commit().await {
            fail("commit on a lease", &error);
        }
    }
    client.close().await;

    // ---- A server without TLS
    let mut admin = match Client::connect(&handle, &config()).await {
        Ok(client) => client,
        Err(error) => fail("connect", &error),
    };
    ok("ssl off", admin.query("alter system set ssl = off").await);
    ok("reload", admin.query("select pg_reload_conf()").await);
    handle.sleep(std::time::Duration::from_millis(500)).await;
    match Client::connect(&handle, &config().ssl_mode(SslMode::Require)).await {
        Err(Error::Tls(_)) => {}
        _ => check("TLS is required of a server that has none", false),
    }
    let bare = match Client::connect(&handle, &config()).await {
        Ok(client) => client,
        Err(error) => fail("connect by default to a server without TLS", &error),
    };
    check("the default goes without TLS when there is none", !bare.is_encrypted());
    bare.close().await;
    ok("ssl on", admin.query("alter system set ssl = on").await);
    ok("reload", admin.query("select pg_reload_conf()").await);
    admin.close().await;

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
