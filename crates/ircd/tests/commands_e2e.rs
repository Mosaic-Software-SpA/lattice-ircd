//! End-to-end call/response tests against a real TLS server instance.
//!
//! Every test boots the actual runtime on a loopback listener, connects with a
//! real post-quantum mutual-TLS client, sends IRC lines, and asserts on the
//! exact replies. Numeric codes are the contract; line text is checked only
//! where the parameter content matters.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::time::Duration;

use support::{TestCerts, TestClient, TestServer};

fn certs() -> Option<&'static TestCerts> {
    support::require_mldsa().then(TestCerts::shared)
}

fn assert_has_numeric(lines: &[String], code: u16) {
    let needle = format!(" {code:03}");
    assert!(
        lines.iter().any(|line| line.contains(&needle)),
        "missing numeric {code:03} in {lines:#?}"
    );
}

fn assert_has_text(lines: &[String], text: &str) {
    assert!(
        lines.iter().any(|line| line.contains(text)),
        "missing {text:?} in {lines:#?}"
    );
}

#[tokio::test]
async fn registration_returns_the_welcome_burst_and_isupport() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;

    alice.send("NICK alice").await;
    alice.send("USER alice 0 * :Alice").await;
    let lines = alice.read_until_any(&[" 376 ", " 422 "]).await;

    for code in [1, 2, 3, 4, 5, 251, 255] {
        assert_has_numeric(&lines, code);
    }
    assert_has_text(&lines, "CASEMAPPING=rfc1459");
    assert_has_text(&lines, "Test MOTD line");
    assert_has_numeric(&lines, 375);
    assert_has_numeric(&lines, 372);
    assert_has_numeric(&lines, 376);
    assert!(
        lines.last().is_some_and(|line| line.contains(" 376 ")),
        "the burst must end with end-of-MOTD: {lines:#?}"
    );
}

#[tokio::test]
async fn registration_accepts_nick_and_user_in_either_order() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.send("USER alice 0 * :Alice").await;
    alice.send("NICK alice").await;
    let lines = alice.read_until_any(&[" 376 ", " 422 "]).await;
    assert_has_numeric(&lines, 1);

    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.send("NICK bob").await;
    bob.send("USER bob 0 * :Bob").await;
    let lines = bob.read_until_any(&[" 376 ", " 422 "]).await;
    assert_has_numeric(&lines, 1);
}

#[tokio::test]
async fn a_reconnect_with_the_same_client_certificate_replaces_the_old_session() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut first = TestClient::connect(&server, certs, "alice").await;
    first.register("cassidy").await;

    let mut second = TestClient::connect(&server, certs, "alice").await;
    second.register("cassidy").await;

    let lines = first.lines_until_closed().await;
    assert_has_text(&lines, "Connection replaced by a new session");

    second.send("PING still-here").await;
    let lines = second.read_until("PONG").await;
    assert_has_text(&lines, "still-here");
}

#[tokio::test]
async fn nickname_and_registration_errors_use_the_documented_numerics() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.send("JOIN #tooearly").await;
    assert!(alice.expect_numeric(451).await.contains(" 451"));

    // The design document: a NICK with no parameter is 431, not 461.
    alice.send("NICK").await;
    assert!(alice.expect_numeric(431).await.contains(" 431"));

    alice.send("NICK :").await;
    assert!(alice.expect_numeric(432).await.contains(" 432"));

    alice.send("USER onlythree 0 *").await;
    assert!(alice.expect_numeric(461).await.contains(" 461"));

    alice.register("alice").await;
    alice.send("USER again 0 * :Again").await;
    assert!(alice.expect_numeric(462).await.contains(" 462"));
    alice.send("PASS late").await;
    assert!(alice.expect_numeric(462).await.contains(" 462"));
    alice.send("BOGUS").await;
    assert!(alice.expect_numeric(421).await.contains(" 421"));

    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.send("NICK alice").await;
    assert!(bob.expect_numeric(433).await.contains(" 433"));
    bob.register("bob").await;
}

#[tokio::test]
async fn ping_without_origin_gets_409_and_ping_round_trips() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;

    alice.send("PING").await;
    assert!(alice.expect_numeric(409).await.contains(" 409"));

    alice.send("PING :token-123").await;
    let lines = alice.read_until("PONG").await;
    // The answering server first, the client's token last, where clients
    // that measure lag look for it.
    assert_has_text(&lines, "PONG irc.test token-123");
}

#[tokio::test]
async fn quit_broadcasts_to_channel_members_and_closes_the_connection() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    alice.send("JOIN #room").await;
    let _ = alice.read_until(" 366 ").await;
    bob.send("JOIN #room").await;
    let _ = bob.read_until(" 366 ").await;
    let _ = alice.lines_for(Duration::from_millis(100)).await;

    alice.send("QUIT :bye now").await;
    let lines = bob.lines_for(Duration::from_millis(500)).await;
    assert_has_text(&lines, "QUIT");
    assert_has_text(&lines, "bye now");

    let closed = alice.lines_until_closed().await;
    assert!(
        !closed.iter().any(|line| line.contains(" 001 ")),
        "the connection should close without a second welcome"
    );
}

#[tokio::test]
async fn server_password_forms_accept_and_refuse_registration() {
    let Some(certs) = certs() else { return };
    let password_hash = ircd_core::auth::hash_password("join-secret").unwrap();
    let server = TestServer::start(certs, |config| {
        config.server.password_hash = Some(password_hash);
    })
    .await;

    let mut no_pass = TestClient::connect(&server, certs, "alice").await;
    no_pass.send("NICK alice").await;
    no_pass.send("USER alice 0 * :Alice").await;
    assert!(no_pass.expect_numeric(464).await.contains(" 464"));
    let after = no_pass.lines_until_closed().await;
    assert!(
        !after.iter().any(|line| line.contains(" 001 ")),
        "{after:?}"
    );

    let mut wrong = TestClient::connect(&server, certs, "bob").await;
    wrong.send("PASS wrong-secret").await;
    wrong.send("NICK bob").await;
    wrong.send("USER bob 0 * :Bob").await;
    assert!(wrong.expect_numeric(464).await.contains(" 464"));
    let after = wrong.lines_until_closed().await;
    assert!(
        !after.iter().any(|line| line.contains(" 001 ")),
        "{after:?}"
    );

    let mut good = TestClient::connect(&server, certs, "carol").await;
    good.register_with_password("carol", "join-secret").await;
}

#[tokio::test]
async fn privmsg_and_notice_error_forms_use_the_documented_numerics() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;

    alice.send("PRIVMSG").await;
    assert!(alice.expect_numeric(411).await.contains(" 411"));

    alice.send("PRIVMSG bob").await;
    assert!(alice.expect_numeric(412).await.contains(" 412"));

    alice.send("PRIVMSG nosuch :hello").await;
    assert!(alice.expect_numeric(401).await.contains(" 401"));

    alice.send("PRIVMSG #nosuch :hello").await;
    assert!(alice.expect_numeric(403).await.contains(" 403"));

    alice.send("PRIVMSG !ABCDEroom :hello").await;
    assert!(alice.expect_numeric(403).await.contains(" 403"));

    alice.send("PRIVMSG bob,carol,dave,erin,frank :hello").await;
    assert!(alice.expect_numeric(407).await.contains(" 407"));

    alice.send("NOTICE nosuch :hello").await;
    alice.send("NOTICE").await;
    let lines: Vec<String> = alice.lines_for(Duration::from_millis(250)).await;
    assert!(
        lines
            .iter()
            .all(|line| !line.contains(" 401 ") && !line.contains(" 411 ")),
        "NOTICE must never generate error replies: {lines:#?}"
    );
}

#[tokio::test]
async fn privmsg_delivery_forms_and_away_replies() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    bob.send("AWAY :gone fishing").await;
    assert!(bob.expect_numeric(306).await.contains(" 306"));

    alice.send("PRIVMSG bob :hello").await;
    let reply = alice.expect_numeric(301).await;
    assert!(reply.contains("gone fishing"), "away reply was {reply:?}");
    assert_has_text(&bob.read_until("PRIVMSG bob").await, "hello");

    alice.send("NOTICE bob :quiet note").await;
    assert_has_text(
        &bob.read_until("NOTICE bob :quiet note").await,
        "quiet note",
    );
    let notice_errors: Vec<String> = alice.lines_for(Duration::from_millis(150)).await;
    assert!(
        !notice_errors.iter().any(|line| line.contains(" 301 ")),
        "NOTICE must not produce an away reply: {notice_errors:#?}"
    );

    alice.send("PRIVMSG bob@irc.test :via server form").await;
    assert_has_text(
        &bob.read_until("via server form").await,
        "PRIVMSG bob :via server form",
    );

    alice.send("PRIVMSG bob@elsewhere.test :wrong server").await;
    assert!(alice.expect_numeric(402).await.contains(" 402"));

    alice.send("PRIVMSG bob!~bob@127.0.0.1 :mask form").await;
    assert_has_text(&bob.read_until("mask form").await, "mask form");

    bob.send("AWAY").await;
    assert!(bob.expect_numeric(305).await.contains(" 305"));
    alice.send("PRIVMSG bob :back").await;
    assert_has_text(&bob.read_until("back").await, "back");
    let away_errors: Vec<String> = alice.lines_for(Duration::from_millis(150)).await;
    assert!(
        !away_errors.iter().any(|line| line.contains(" 301 ")),
        "a returned user must not produce an away reply: {away_errors:#?}"
    );
}

#[tokio::test]
async fn channel_join_names_topic_and_part_forms() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    alice.send("JOIN #room").await;
    let joined = alice.read_until(" 366 ").await;
    assert_has_text(&joined, "JOIN #room");
    assert_has_numeric(&joined, 331);
    assert_has_text(&joined, " 353 ");
    assert_has_text(&joined, "@alice");

    bob.send("JOIN #room").await;
    let bob_joined = bob.read_until(" 366 ").await;
    assert_has_numeric(&bob_joined, 331);
    assert_has_text(&bob_joined, " 353 ");
    assert_has_text(&alice.read_until("JOIN #room").await, "bob");

    alice.send("TOPIC #room").await;
    assert!(alice.expect_numeric(331).await.contains(" 331"));

    alice.send("TOPIC #room :hello world").await;
    assert_has_text(&alice.read_until("TOPIC").await, "hello world");
    assert_has_text(&bob.read_until("TOPIC").await, "hello world");
    alice.send("TOPIC #room").await;
    let topic = alice.expect_numeric(332).await;
    assert!(topic.contains("hello world"), "topic reply was {topic:?}");

    alice.send("MODE #room +t").await;
    let _ = alice.read_until("+t").await;
    let _ = bob.read_until("+t").await;
    bob.send("TOPIC #room :not allowed").await;
    assert!(bob.expect_numeric(482).await.contains(" 482"));

    alice.send("NAMES #room").await;
    let names = alice.read_until(" 366 ").await;
    assert_has_text(&names, " 353 ");
    assert_has_text(&names, "@alice");

    alice.send("LIST").await;
    let list = alice.read_until(" 323 ").await;
    assert_has_text(&list, " 322 ");
    assert_has_text(&list, "#room");

    bob.send("PART #room :bye").await;
    assert_has_text(&bob.read_until("PART #room").await, "bye");
    assert_has_text(
        &alice.lines_for(Duration::from_millis(300)).await,
        "PART #room",
    );
    bob.send("PART #room").await;
    assert!(bob.expect_numeric(442).await.contains(" 442"));
    bob.send("PART #nosuch").await;
    assert!(bob.expect_numeric(403).await.contains(" 403"));

    alice.send("PART #room").await;
    assert_has_text(&alice.read_until("PART #room").await, "PART #room");
}

#[tokio::test]
async fn join_restrictions_use_key_limit_invite_and_ban_numerics() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    let mut carol = TestClient::connect(&server, certs, "carol").await;
    carol.register("carol").await;

    alice.send("JOIN #key").await;
    let _ = alice.read_until(" 366 ").await;
    alice.send("MODE #key +k secret").await;
    let _ = alice.read_until("+k").await;
    bob.send("JOIN #key wrong").await;
    assert!(bob.expect_numeric(475).await.contains(" 475"));
    bob.send("JOIN #key secret").await;
    let _ = bob.read_until(" 366 ").await;

    alice.send("MODE #key +l 1").await;
    let _ = alice.read_until("+l").await;
    carol.send("JOIN #key secret").await;
    assert!(carol.expect_numeric(471).await.contains(" 471"));

    alice.send("JOIN #invite").await;
    let _ = alice.read_until(" 366 ").await;
    alice.send("MODE #invite +i").await;
    let _ = alice.read_until("+i").await;
    bob.send("JOIN #invite").await;
    assert!(bob.expect_numeric(473).await.contains(" 473"));
    alice.send("INVITE bob #invite").await;
    assert!(alice.expect_numeric(341).await.contains(" 341"));
    assert_has_text(&bob.read_until("INVITE bob #invite").await, "INVITE");
    bob.send("JOIN #invite").await;
    let _ = bob.read_until(" 366 ").await;
    alice.send("INVITE bob #invite").await;
    assert!(alice.expect_numeric(443).await.contains(" 443"));

    alice.send("JOIN #ban").await;
    let _ = alice.read_until(" 366 ").await;
    alice.send("MODE #ban +b *!*@127.0.0.1").await;
    let _ = alice.read_until("+b").await;
    carol.send("JOIN #ban").await;
    assert!(carol.expect_numeric(474).await.contains(" 474"));

    alice.send("JOIN !ABCDEroom").await;
    assert!(alice.expect_numeric(476).await.contains(" 476"));
    alice.send("JOIN notachannel").await;
    assert!(alice.expect_numeric(403).await.contains(" 403"));
}

#[tokio::test]
async fn the_channel_limit_is_enforced_per_user() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.limits.channels_per_user = 1;
    })
    .await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;

    alice.send("JOIN #one").await;
    let _ = alice.read_until(" 366 ").await;
    alice.send("JOIN #two").await;
    assert!(alice.expect_numeric(405).await.contains(" 405"));
}

#[tokio::test]
async fn invite_and_kick_forms_use_their_documented_numerics() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    let mut carol = TestClient::connect(&server, certs, "carol").await;
    carol.register("carol").await;

    alice.send("JOIN #kick").await;
    let _ = alice.read_until(" 366 ").await;
    bob.send("JOIN #kick").await;
    let _ = bob.read_until(" 366 ").await;
    let _ = alice.lines_for(Duration::from_millis(100)).await;

    bob.send("KICK #kick carol").await;
    assert!(bob.expect_numeric(482).await.contains(" 482"));
    alice.send("KICK #kick nosuch").await;
    assert!(alice.expect_numeric(401).await.contains(" 401"));
    alice.send("KICK #kick carol").await;
    assert!(alice.expect_numeric(441).await.contains(" 441"));

    alice.send("INVITE nosuch #kick").await;
    assert!(alice.expect_numeric(401).await.contains(" 401"));

    alice.send("KICK #kick bob :reason").await;
    assert_has_text(&alice.read_until("KICK #kick bob").await, "reason");
    assert_has_text(&bob.read_until("KICK #kick bob").await, "reason");

    alice.send("NAMES #kick").await;
    let names = alice.read_until(" 366 ").await;
    assert_has_text(&names, "@alice");
    assert!(!names.iter().any(|line| line.contains("@bob")));

    bob.send("JOIN #kick").await;
    let _ = bob.read_until(" 366 ").await;
    alice.send("INVITE bob #kick").await;
    assert!(alice.expect_numeric(443).await.contains(" 443"));
}

#[tokio::test]
async fn channel_and_user_mode_forms() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    alice.send("JOIN #modes").await;
    let _ = alice.read_until(" 366 ").await;
    bob.send("JOIN #modes").await;
    let _ = bob.read_until(" 366 ").await;
    let _ = alice.lines_for(Duration::from_millis(100)).await;

    alice.send("MODE #modes +mnt").await;
    let flags = alice.lines_for(Duration::from_millis(300)).await;
    for flag in ["+m", "+n", "+t"] {
        assert_has_text(&flags, flag);
    }
    alice.send("MODE #modes").await;
    assert!(alice.expect_numeric(324).await.contains("+mnt"));

    alice.send("MODE #modes +k secret").await;
    let _ = alice.read_until("+k").await;
    alice.send("MODE #modes +l 5").await;
    let _ = alice.read_until("+l").await;
    alice.send("MODE #modes").await;
    let modes = alice.expect_numeric(324).await;
    assert!(modes.contains("+mntkl"), "mode query was {modes:?}");
    assert!(modes.contains("secret"));
    assert!(modes.contains(" 5"));

    alice.send("MODE #modes +o bob").await;
    let _ = alice.read_until("+o").await;
    alice.send("MODE #modes +v bob").await;
    let _ = alice.read_until("+v").await;

    alice.send("MODE #modes +b *!*@bad.example").await;
    let _ = alice.read_until("+b").await;
    alice.send("MODE #modes +b").await;
    let bans = alice.read_until(" 368 ").await;
    assert_has_text(&bans, " 367 ");
    assert_has_text(&bans, "*!*@bad.example");

    // The design document lists 472: an unknown mode is refused by name.
    alice.send("MODE #modes +z").await;
    assert!(alice.expect_numeric(472).await.contains(" 472 alice z "));

    alice.send("MODE #modes +p").await;
    let _ = alice.read_until("+p").await;
    alice.send("MODE #modes +s").await;
    let _ = alice.read_until("+s").await;
    alice.send("MODE #modes").await;
    let modes = alice.expect_numeric(324).await;
    let flags = modes
        .split(' ')
        .find(|token| token.starts_with('+'))
        .unwrap_or_default();
    assert!(flags.contains('s'), "secret must be set: {flags:?}");
    assert!(!flags.contains('p'), "private must be cleared: {flags:?}");

    alice.send("MODE alice").await;
    assert!(alice.expect_numeric(221).await.contains('Z'));
    alice.send("MODE alice +i").await;
    assert_has_text(&alice.read_until("MODE alice").await, "+i");
    alice.send("MODE alice +z").await;
    assert!(alice.expect_numeric(501).await.contains(" 501"));
    alice.send("MODE bob").await;
    assert!(alice.expect_numeric(502).await.contains(" 502"));

    alice.send("JOIN +modeless").await;
    let _ = alice.read_until(" 366 ").await;
    alice.send("MODE +modeless +m").await;
    assert!(alice.expect_numeric(477).await.contains(" 477"));
}

#[tokio::test]
async fn query_commands_return_their_expected_numerics() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    alice.send("JOIN #query").await;
    let _ = alice.read_until(" 366 ").await;

    alice.send("VERSION").await;
    assert!(alice.expect_numeric(351).await.contains("irc.test"));
    alice.send("TIME").await;
    assert!(alice.expect_numeric(391).await.contains("irc.test"));
    alice.send("ADMIN").await;
    for code in [256, 257, 258, 259] {
        assert!(
            alice
                .expect_numeric(code)
                .await
                .contains(&format!(" {code:03}"))
        );
    }
    alice.send("INFO").await;
    let info = alice.read_until(" 374 ").await;
    assert_has_numeric(&info, 371);
    alice.send("LINKS").await;
    let links = alice.read_until(" 365 ").await;
    assert_has_numeric(&links, 364);
    alice.send("STATS u").await;
    let stats = alice.read_until(" 219 ").await;
    assert_has_numeric(&stats, 242);
    alice.send("LUSERS").await;
    let lusers = alice.read_until(" 255 ").await;
    assert_has_numeric(&lusers, 251);
    assert_has_numeric(&lusers, 254);
    alice.send("MOTD").await;
    let motd = alice.read_until(" 376 ").await;
    assert_has_numeric(&motd, 375);
    assert_has_numeric(&motd, 372);
    alice.send("TRACE").await;
    let trace = alice.read_until(" 262 ").await;
    assert!(!trace.is_empty());
    assert_has_numeric(&trace, 206);
}

#[tokio::test]
async fn who_whois_whowas_ison_and_userhost_forms() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    alice.send("JOIN #who").await;
    let _ = alice.read_until(" 366 ").await;
    bob.send("JOIN #who").await;
    let _ = bob.read_until(" 366 ").await;

    alice.send("WHO #who").await;
    let who = alice.read_until(" 315 ").await;
    assert_has_numeric(&who, 352);
    assert_has_text(&who, "alice");

    alice.send("WHOIS bob").await;
    let whois = alice.read_until(" 318 ").await;
    for code in [311, 312, 276, 317, 318, 671] {
        assert_has_numeric(&whois, code);
    }
    assert_has_text(&whois, "#who");

    alice.send("ISON alice nosuch").await;
    let ison = alice.expect_numeric(303).await;
    assert!(ison.contains("alice"));
    assert!(!ison.contains("nosuch"));

    alice.send("USERHOST alice").await;
    let userhost = alice.expect_numeric(302).await;
    assert!(userhost.contains("alice=+"), "userhost was {userhost:?}");

    alice.send("AWAY :at lunch").await;
    assert!(alice.expect_numeric(306).await.contains(" 306"));
    alice.send("WHOIS alice").await;
    assert_has_text(&alice.read_until(" 318 ").await, "at lunch");
    alice.send("AWAY").await;
    assert!(alice.expect_numeric(305).await.contains(" 305"));

    alice.send("NICK alice2").await;
    alice.send("WHOWAS alice").await;
    let whowas = alice.read_until(" 369 ").await;
    assert_has_numeric(&whowas, 314);
    assert_has_numeric(&whowas, 312);
    alice.send("WHOWAS nobody").await;
    let missing = alice.read_until(" 369 ").await;
    assert_has_numeric(&missing, 406);
}

#[tokio::test]
async fn operator_authentication_and_refusals() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.operators.push(support::operator());
    })
    .await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    for line in [
        "KILL bob :nope",
        "WALLOPS :nope",
        "REHASH",
        "DIE",
        "RESTART",
    ] {
        alice.send(line).await;
        assert!(
            alice.expect_numeric(481).await.contains(" 481"),
            "{line} must be refused for a non-operator"
        );
    }

    alice.send("OPER admin wrong-secret").await;
    assert!(alice.expect_numeric(464).await.contains(" 464"));
    alice.send("OPER nosuch oper-secret").await;
    assert!(alice.expect_numeric(464).await.contains(" 464"));

    alice.send("OPER admin oper-secret").await;
    assert!(alice.expect_numeric(381).await.contains(" 381"));
    assert_has_text(&alice.read_until("MODE alice").await, "+o");

    alice.send("WHOIS alice").await;
    let whois = alice.read_until(" 318 ").await;
    assert_has_numeric(&whois, 313);

    alice.send("STATS o").await;
    let stats = alice.read_until(" 219 ").await;
    assert_has_numeric(&stats, 243);

    alice.send("DIE").await;
    assert!(alice.expect_numeric(481).await.contains(" 481"));
    alice.send("RESTART").await;
    assert!(alice.expect_numeric(481).await.contains(" 481"));
    alice.send("PING :still-here").await;
    assert_has_text(&alice.read_until("PONG").await, "still-here");

    let restricted = TestServer::start(certs, |config| {
        let mut operator = support::operator();
        operator.host_mask = "*@192.0.2.*".to_owned();
        config.operators.push(operator);
    })
    .await;
    let mut carol = TestClient::connect(&restricted, certs, "carol").await;
    carol.register("carol").await;
    carol.send("OPER admin oper-secret").await;
    assert!(carol.expect_numeric(491).await.contains(" 491"));
}

#[tokio::test]
async fn kill_disconnects_the_target_and_reserves_the_nickname() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.operators.push(support::operator());
    })
    .await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    alice.send("OPER admin oper-secret").await;
    assert!(alice.expect_numeric(381).await.contains(" 381"));
    let _ = alice.read_until("MODE alice").await;

    alice.send("JOIN #kill").await;
    let _ = alice.read_until(" 366 ").await;
    bob.send("JOIN #kill").await;
    let _ = bob.read_until(" 366 ").await;
    let _ = alice.lines_for(Duration::from_millis(100)).await;

    alice.send("KILL bob :policy violation").await;
    let killed = bob.read_until("KILL bob").await;
    assert_has_text(&killed, "policy violation");
    let _ = bob.lines_until_closed().await;

    let quit = alice.lines_for(Duration::from_millis(500)).await;
    assert_has_text(&quit, "QUIT");
    assert_has_text(&quit, "policy violation");

    let mut carol = TestClient::connect(&server, certs, "carol").await;
    carol.send("NICK bob").await;
    assert!(carol.expect_numeric(437).await.contains(" 437"));
    carol.send("NICK bob2").await;
    carol.send("USER bob2 0 * :Bob Two").await;
    let _ = carol.read_until_any(&[" 376 ", " 422 "]).await;
}

#[tokio::test]
async fn wallops_reaches_only_users_with_mode_w() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.operators.push(support::operator());
    })
    .await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut carol = TestClient::connect(&server, certs, "carol").await;
    carol.register("carol").await;
    let mut dave = TestClient::connect(&server, certs, "dave").await;
    dave.register("dave").await;

    alice.send("OPER admin oper-secret").await;
    assert!(alice.expect_numeric(381).await.contains(" 381"));
    let _ = alice.read_until("MODE alice").await;
    carol.send("MODE carol +w").await;
    let _ = carol.read_until("MODE carol").await;

    alice.send("WALLOPS :maintenance soon").await;
    assert_has_text(&carol.read_until("maintenance soon").await, "WALLOPS");
    let missed = dave.lines_for(Duration::from_millis(300)).await;
    assert!(
        !missed.iter().any(|line| line.contains("maintenance soon")),
        "a user without +w received WALLOPS: {missed:#?}"
    );
}

#[tokio::test]
async fn rehash_reloads_the_motd() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.operators.push(support::operator());
    })
    .await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    alice.send("OPER admin oper-secret").await;
    assert!(alice.expect_numeric(381).await.contains(" 381"));
    let _ = alice.read_until("MODE alice").await;

    std::fs::write(server.motd_path(), "Reloaded MOTD line\n").unwrap();
    alice.send("REHASH").await;
    assert!(alice.expect_numeric(382).await.contains(" 382"));
    tokio::time::sleep(Duration::from_millis(200)).await;

    alice.send("MOTD").await;
    let motd = alice.read_until(" 376 ").await;
    assert_has_text(&motd, "Reloaded MOTD line");
}

#[tokio::test]
async fn enabled_die_stops_the_listener() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.server.allow_die = true;
        config.operators.push(support::operator());
    })
    .await;
    let port = server.port();

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    alice.send("OPER admin oper-secret").await;
    assert!(alice.expect_numeric(381).await.contains(" 381"));
    let _ = alice.read_until("MODE alice").await;

    alice.send("DIE").await;
    let _ = alice.lines_until_closed().await;
    assert!(server.wait_for_exit().await, "the server did not stop");

    let mut refused = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
        {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(refused, "the listener still accepted connections after DIE");
}

#[tokio::test]
async fn unsupported_commands_return_their_documented_errors() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;

    alice.send("SUMMON someone").await;
    assert!(alice.expect_numeric(445).await.contains(" 445"));
    alice.send("USERS").await;
    assert!(alice.expect_numeric(446).await.contains(" 446"));
    alice.send("SERVICE someone").await;
    assert!(alice.expect_numeric(421).await.contains(" 421"));
    alice.send("CONNECT remote.test").await;
    assert!(alice.expect_numeric(481).await.contains(" 481"));
    alice.send("SQUIT remote.test").await;
    assert!(alice.expect_numeric(481).await.contains(" 481"));

    alice.send("ERROR :ignored").await;
    let ignored = alice.lines_for(Duration::from_millis(200)).await;
    assert!(
        ignored.is_empty(),
        "a client ERROR must not produce a reply: {ignored:#?}"
    );
}

#[tokio::test]
async fn channel_send_restrictions_use_404() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;

    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    let mut carol = TestClient::connect(&server, certs, "carol").await;
    carol.register("carol").await;
    let mut dave = TestClient::connect(&server, certs, "dave").await;
    dave.register("dave").await;

    alice.send("JOIN #moderated").await;
    let _ = alice.read_until(" 366 ").await;
    alice.send("MODE #moderated +m").await;
    let _ = alice.read_until("+m").await;
    bob.send("JOIN #moderated").await;
    let _ = bob.read_until(" 366 ").await;
    dave.send("JOIN #moderated").await;
    let _ = dave.read_until(" 366 ").await;

    bob.send("PRIVMSG #moderated :blocked").await;
    assert!(bob.expect_numeric(404).await.contains(" 404"));
    alice.send("MODE #moderated +v bob").await;
    let _ = alice.read_until("+v").await;
    bob.send("PRIVMSG #moderated :allowed").await;
    assert_has_text(&alice.read_until("PRIVMSG #moderated").await, "allowed");

    alice.send("MODE #moderated +n").await;
    let _ = alice.read_until("+n").await;
    carol.send("PRIVMSG #moderated :external").await;
    assert!(carol.expect_numeric(404).await.contains(" 404"));

    alice.send("MODE #moderated +b *!*@127.0.0.1").await;
    let _ = alice.read_until("+b").await;
    dave.send("PRIVMSG #moderated :banned").await;
    assert!(dave.expect_numeric(404).await.contains(" 404"));
}

#[tokio::test]
async fn topic_clearing_and_multi_channel_forms() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;

    alice.send("JOIN #alpha,#beta").await;
    let joined = alice.lines_for(Duration::from_millis(400)).await;
    assert!(
        joined.iter().filter(|line| line.contains(" 366 ")).count() >= 2,
        "both channels must be joined: {joined:#?}"
    );

    alice.send("TOPIC #alpha :temporary").await;
    assert_has_text(&alice.read_until("TOPIC #alpha").await, "temporary");
    alice.send("TOPIC #alpha :").await;
    let cleared = alice.read_until("TOPIC #alpha").await;
    assert!(
        cleared
            .last()
            .is_some_and(|line| line.ends_with("TOPIC #alpha :")),
        "clearing the topic must broadcast an empty topic: {cleared:#?}"
    );
    alice.send("TOPIC #alpha").await;
    assert!(alice.expect_numeric(331).await.contains(" 331"));

    alice.send("JOIN 0").await;
    let parted = alice.lines_for(Duration::from_millis(400)).await;
    assert!(
        parted.iter().filter(|line| line.contains("PART")).count() >= 2,
        "JOIN 0 must part every channel: {parted:#?}"
    );
}

#[tokio::test]
async fn mask_messages_require_an_operator_and_enforce_wildcard_rules() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.operators.push(support::operator());
    })
    .await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    alice.send("PRIVMSG $*.test :not an oper").await;
    assert!(alice.expect_numeric(481).await.contains(" 481"));

    alice.send("OPER admin oper-secret").await;
    assert!(alice.expect_numeric(381).await.contains(" 381"));
    let _ = alice.read_until("MODE alice").await;

    alice.send("PRIVMSG $irc* :missing level").await;
    assert!(alice.expect_numeric(413).await.contains(" 413"));
    alice.send("PRIVMSG $irc.* :wildcard top level").await;
    assert!(alice.expect_numeric(414).await.contains(" 414"));
    alice.send("PRIVMSG $*.test :server mask").await;
    assert_has_text(&bob.read_until("server mask").await, "PRIVMSG $*.test");
}

#[tokio::test]
async fn names_who_and_whois_variants() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;
    alice.send("JOIN #visible").await;
    let _ = alice.read_until(" 366 ").await;
    bob.send("JOIN #visible").await;
    let _ = bob.read_until(" 366 ").await;

    alice.send("NAMES").await;
    let names = alice.read_until(" 366 ").await;
    assert_has_text(&names, " 353 ");
    assert_has_text(&names, "#visible");
    assert_has_text(&names, "alice");

    alice.send("WHO").await;
    let who = alice.read_until(" 315 ").await;
    assert_has_numeric(&who, 352);
    assert_has_text(&who, "bob");

    alice.send("WHOIS nosuch").await;
    assert!(alice.expect_numeric(401).await.contains(" 401"));
    alice.send("WHOIS other.test bob").await;
    assert!(alice.expect_numeric(402).await.contains(" 402"));
    alice.send("WHOIS bob,alice").await;
    let first = alice.read_until(" 318 ").await;
    assert_has_numeric(&first, 311);
    let second = alice.read_until(" 318 ").await;
    assert_has_numeric(&second, 311);
}

#[tokio::test]
async fn a_server_without_a_motd_reports_422() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.server.motd_file = None;
    })
    .await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    alice.send("MOTD").await;
    assert!(alice.expect_numeric(422).await.contains(" 422"));
}

#[tokio::test]
async fn except_and_invite_mask_lists_use_their_numerics() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    alice.send("JOIN #lists").await;
    let _ = alice.read_until(" 366 ").await;

    alice.send("MODE #lists +e *!*@bad.example").await;
    let _ = alice.read_until("+e").await;
    alice.send("MODE #lists +e").await;
    let excepts = alice.read_until(" 349 ").await;
    assert_has_numeric(&excepts, 348);
    assert_has_text(&excepts, "*!*@bad.example");

    alice.send("MODE #lists +I *!*@good.example").await;
    let _ = alice.read_until("+I").await;
    alice.send("MODE #lists +I").await;
    let invites = alice.read_until(" 347 ").await;
    assert_has_numeric(&invites, 346);
    assert_has_text(&invites, "*!*@good.example");

    alice.send("MODE #lists +b").await;
    let bans = alice.read_until(" 368 ").await;
    assert!(!bans.iter().any(|line| line.contains(" 367 ")));

    bob.send("MODE #lists +b").await;
    assert!(bob.expect_numeric(442).await.contains(" 442"));
}

#[tokio::test]
async fn anonymous_local_and_secret_channels_protect_membership() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    alice.send("JOIN &anon").await;
    let _ = alice.read_until(" 366 ").await;
    alice.send("MODE &anon +a").await;
    let _ = alice.read_until("+a").await;
    bob.send("JOIN &anon").await;
    let _ = bob.read_until(" 366 ").await;

    bob.send("NAMES &anon").await;
    let names = bob.read_until(" 366 ").await;
    assert!(!names.iter().any(|line| line.contains("alice")));
    assert_has_text(&names, "bob");

    bob.send("PRIVMSG &anon :anonymous hello").await;
    let relayed = alice.read_until("PRIVMSG &anon").await;
    assert_has_text(&relayed, "anonymous!anonymous@anonymous.");
    assert_has_text(&relayed, "anonymous hello");

    alice.send("JOIN #secret").await;
    let _ = alice.read_until(" 366 ").await;
    alice.send("MODE #secret +s").await;
    let _ = alice.read_until("+s").await;

    bob.send("LIST").await;
    let list = bob.read_until(" 323 ").await;
    assert!(!list.iter().any(|line| line.contains("#secret")));

    bob.send("NAMES #secret").await;
    let names = bob.read_until(" 366 ").await;
    assert!(!names.iter().any(|line| line.contains(" 353 ")));

    bob.send("WHOIS alice").await;
    let whois = bob.read_until(" 318 ").await;
    assert!(
        !whois
            .iter()
            .any(|line| line.contains(" 319 ") && line.contains("#secret")),
        "a secret channel must not appear in WHOIS: {whois:#?}"
    );
}

async fn operator_on(server: &TestServer, certs: &support::TestCerts) -> TestClient {
    let mut alice = TestClient::connect(server, certs, "alice").await;
    alice.register("alice").await;
    alice.send("OPER admin oper-secret").await;
    assert!(alice.expect_numeric(381).await.contains(" 381"));
    alice
}

#[tokio::test]
async fn restart_ends_the_runtime_with_a_failure_so_a_supervisor_starts_it_again() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.server.allow_restart = true;
        config.operators.push(support::operator());
    })
    .await;
    let mut alice = operator_on(&server, certs).await;
    alice.send("RESTART").await;
    let _ = alice.lines_until_closed().await;
    let result = server.exit_result().await.expect("the server did not stop");
    let error = result.expect_err("RESTART must not look like a clean stop");
    assert!(error.contains("restart"), "{error}");
}

#[tokio::test]
async fn die_ends_the_runtime_cleanly_so_a_supervisor_leaves_it_stopped() {
    let Some(certs) = certs() else { return };
    let server = TestServer::start(certs, |config| {
        config.server.allow_die = true;
        config.operators.push(support::operator());
    })
    .await;
    let mut alice = operator_on(&server, certs).await;
    alice.send("DIE").await;
    let _ = alice.lines_until_closed().await;
    assert_eq!(server.exit_result().await, Some(Ok(())));
}

#[tokio::test]
async fn a_shutdown_tells_every_client_and_closes_its_connection_before_the_runtime_ends() {
    let Some(certs) = certs() else { return };
    let mut server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    let mut bob = TestClient::connect(&server, certs, "bob").await;
    bob.register("bob").await;

    server.request_shutdown();
    for client in [&mut alice, &mut bob] {
        let lines = client.lines_until_closed().await;
        assert_has_text(&lines, "ERROR :Server shutting down");
    }
    assert_eq!(server.exit_result().await, Some(Ok(())));
}

#[tokio::test]
async fn a_client_that_never_reads_cannot_hold_up_a_shutdown() {
    let Some(certs) = certs() else { return };
    let mut server = TestServer::start(certs, |_| {}).await;
    let mut alice = TestClient::connect(&server, certs, "alice").await;
    alice.register("alice").await;
    // An unfinished handshake is pending as well.
    let _idle = tokio::net::TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    server.request_shutdown();
    // `exit_result` allows five seconds; nothing is read from `alice`.
    assert_eq!(server.exit_result().await, Some(Ok(())));
}
