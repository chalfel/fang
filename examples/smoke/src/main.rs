//! End-to-end checks against a real server, which `shim/test.sh` starts:
//! PostgreSQL on 127.0.0.1:55432, with user, password and database `fang`.

use fang::{Client, Config, Error, Rows};

fn config() -> Config {
    Config::new("fang").port(55432).password("fang")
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

fn main() {
    // ---- Connecting
    let mut client = match Client::connect(&config()) {
        Ok(client) => client,
        Err(error) => fail("connect", &error),
    };
    check("idle after connecting", client.status == b'I');

    match Client::connect(&config().password("wrong")) {
        Err(Error::Server(error)) => check("wrong password is 28P01", error.code == b"28P01"),
        _ => check("wrong password is refused", false),
    }
    match Client::connect(&config().database("no_such_database")) {
        Err(Error::Server(error)) => check("unknown database is 3D000", error.code == b"3D000"),
        _ => check("unknown database is refused", false),
    }
    match Client::connect(&config().port(1)) {
        Err(Error::Io(_)) => {}
        _ => check("a closed port is an IO error", false),
    }

    // ---- Simple queries
    let rows = ok("select 1", client.query("select 1 as one, 'two' as two, null as three"));
    check("one row", rows.len() == 1);
    check("three columns", rows.columns().len() == 3);
    check("column names", rows.columns()[0].name == b"one" && rows.columns()[2].name == b"three");
    check("an integer", rows.get_i64(0, 0) == Some(1));
    check("text", rows.get(0, 1) == Some(&b"two"[..]));
    check("a null", rows.get(0, 2).is_none());

    let rows = ok("no rows", client.query("select 1 where false"));
    check("an empty result", rows.len() == 0 && rows.columns().len() == 1);
    let rows = ok("empty query", client.query(""));
    check("an empty query has no columns", rows.columns().is_empty());
    let rows = ok("several statements", client.query("select 1; select 2, 3"));
    check("the last statement's result", rows.get_i64(0, 0) == Some(2) && rows.get_i64(0, 1) == Some(3));

    // ---- Errors leave the connection usable
    check("a syntax error is 42601", code_of(client.query("selec 1")) == b"42601");
    check("idle after an error", client.status == b'I');
    check("division by zero is 22012", code_of(client.query("select 1/0")) == b"22012");
    check("an unknown table is 42P01", code_of(client.query("select * from no_such_table")) == b"42P01");
    check("still working", ok("after errors", client.query("select 7")).get_i64(0, 0) == Some(7));

    // ---- Parameters
    ok("create", client.query("create temp table people (id int primary key, name text, age int)"));
    let rows = ok(
        "insert",
        client.execute("insert into people values ($1, $2, $3)", &[Some(b"1"), Some(b"Ana"), Some(b"31")]),
    );
    check("one row inserted", rows.affected == 1);
    ok("insert a null", client.execute("insert into people values ($1, $2, $3)", &[Some(b"2"), Some(b"Bo"), None]));
    let hostile: &[u8] = b"Robert'); drop table people; --";
    ok("insert hostile text", client.execute("insert into people values ($1, $2, $3)", &[Some(b"3"), Some(hostile), Some(b"9")]));

    let rows = ok("select back", client.execute("select id, name, age from people where id >= $1 order by id", &[Some(b"1")]));
    check("three people", rows.len() == 3);
    check("Ana", rows.get(0, 1) == Some(&b"Ana"[..]) && rows.get_i64(0, 2) == Some(31));
    check("a stored null", rows.get(1, 2).is_none());
    check("hostile text is only text", rows.get(2, 1) == Some(hostile));
    check("a duplicate key is 23505", code_of(client.execute("insert into people values ($1, 'x', 1)", &[Some(b"1")])) == b"23505");
    check("a bad parameter is 22P02", code_of(client.execute("select $1::int", &[Some(b"abc")])) == b"22P02");
    check("too few parameters is 08P01", code_of(client.execute("select $1::int, $2::int", &[Some(b"1")])) == b"08P01");
    let rows = ok("update", client.execute("update people set age = age + 1 where age is not null", &[]));
    check("two rows updated", rows.affected == 2);

    // ---- Types, as text
    let rows = ok("types", client.query("select true, false, 1.5::float8, 'a\"b'::text, '\\x00ff'::bytea, 9223372036854775807::bigint, -5"));
    check("booleans", rows.get_bool(0, 0) == Some(true) && rows.get_bool(0, 1) == Some(false));
    check("a float", rows.get(0, 2) == Some(&b"1.5"[..]));
    check("a quote", rows.get(0, 3) == Some(&b"a\"b"[..]));
    check("bytes as hex", rows.get(0, 4) == Some(&b"\\x00ff"[..]));
    check("a wide integer isn't guessed", rows.get(0, 5) == Some(&b"9223372036854775807"[..]));
    check("a negative", rows.get_i64(0, 6) == Some(-5));
    let rows = ok("unicode", client.execute("select $1::text, length($1)", &[Some("ação ✓".as_bytes())]));
    check("unicode round trips", rows.get(0, 0) == Some("ação ✓".as_bytes()) && rows.get_i64(0, 1) == Some(6));

    // ---- Large results
    let rows = ok("many rows", client.query("select n, n * 2 from generate_series(1, 100000) n"));
    check("100000 rows", rows.len() == 100_000);
    check("the last row", rows.get_i64(99_999, 0) == Some(100_000) && rows.get_i64(99_999, 1) == Some(200_000));
    let rows = ok("a large value", client.query("select repeat('x', 5000000)"));
    check("5 MB in one value", rows.get(0, 0).map(|value| value.len()) == Some(5_000_000));
    let big = vec![b'y'; 3_000_000];
    let rows = ok("a large parameter", client.execute("select length($1::text), md5($1::text)", &[Some(&big)]));
    check("3 MB in one parameter", rows.get_i64(0, 0) == Some(3_000_000));

    // ---- Transactions
    ok("begin", client.query("begin"));
    check("in a transaction", client.status == b'T');
    check("an error inside it", code_of(client.query("select 1/0")) == b"22012");
    check("a failed transaction", client.status == b'E');
    check("refused until rollback", code_of(client.query("select 1")) == b"25P02");
    ok("rollback", client.query("rollback"));
    check("idle again", client.status == b'I');
    ok("begin", client.query("begin"));
    ok("delete", client.query("delete from people"));
    ok("rollback", client.query("rollback"));
    check("rolled back", ok("count", client.query("select count(*) from people")).get_i64(0, 0) == Some(3));

    // ---- Prepared statements and the pipeline
    let add = match client.prepare("select $1::int + $2::int") {
        Ok(statement) => statement,
        Err(error) => fail("prepare", &error),
    };
    check("a prepared run", ok("run", client.run(&add, &[Some(b"2"), Some(b"40")])).get_i64(0, 0) == Some(42));
    check("a run again", ok("run", client.run(&add, &[Some(b"-2"), Some(b"1")])).get_i64(0, 0) == Some(-1));
    match client.prepare("selec nonsense") {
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
    let results = match client.flush() {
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
    let results = match client.flush() {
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
    check("an empty flush", client.flush().map(|results| results.len()).unwrap_or(1) == 0);

    // A queued run is sent before a later plain query.
    client.queue(&add, &[Some(b"5"), Some(b"5")]);
    check("a query after a queue", ok("query", client.query("select 99")).get_i64(0, 0) == Some(99));

    // ---- Two connections don't see each other's temporary tables
    let mut other = match Client::connect(&config()) {
        Ok(client) => client,
        Err(error) => fail("second connect", &error),
    };
    check("another session", code_of(other.query("select * from people")) == b"42P01");
    other.close();

    // ---- The server going away is an error, not a hang
    check("terminated is 57P01", code_of(client.query("select pg_terminate_backend(pg_backend_pid())")) == b"57P01");
    match client.query("select 1") {
        Err(Error::Closed) | Err(Error::Io(_)) => {}
        _ => check("a dead connection is reported", false),
    }

    println!("ok");
}
