COMMENT =	post-quantum IRC server with mandatory ML-DSA mTLS

V =		0.1.2
DISTNAME =	lattice-ircd-${V}
SITES =		https://github.com/Mosaic-Software-SpA/lattice-ircd/releases/download/v${V}/

CATEGORIES =	net
HOMEPAGE =	https://github.com/Mosaic-Software-SpA/lattice-ircd

MAINTAINER =	Cassidy Marble <cassidy@marble.sh>

# MIT OR Apache-2.0
PERMIT_PACKAGE =	Yes

WANTLIB +=	${MODCARGO_WANTLIB} m

MODULES =	devel/cargo
CONFIGURE_STYLE =	cargo
SEPARATE_BUILD =	Yes

# OpenBSD 8.0 packages Rust 1.98.1; the workspace pins 1.100.0. Drop these
# overrides when lang/rust reaches 1.100.0. See ADR 0004.
MODCARGO_BUILD_ARGS +=	--locked --ignore-rust-version
MODCARGO_TEST_ARGS +=	--locked --ignore-rust-version

BUILD_DEPENDS =	devel/cmake \
		devel/gmake

# lattice-ircd-cert invokes the OpenSSL command-line tool for ML-DSA
# credentials.  Base LibreSSL cannot issue ML-DSA certificates, and the
# server itself links no OpenSSL, so this is a tool-only dependency.
# security/openssl/3.5 installs the binary as eopenssl35; see pkg/README.
RUN_DEPENDS =	security/openssl/3.5

# Both workspace binaries are installed explicitly under the distribution
# names, so the module's cargo-install target is not used.
MODCARGO_INSTALL =	No

.include "crates.inc"

do-install:
	${INSTALL_PROGRAM} ${MODCARGO_TARGET_DIR}/release/ircd \
	    ${PREFIX}/bin/lattice-ircd
	${INSTALL_PROGRAM} ${MODCARGO_TARGET_DIR}/release/ircd-cert \
	    ${PREFIX}/bin/lattice-ircd-cert
	${INSTALL_DATA_DIR} ${PREFIX}/share/examples/lattice-ircd
	sed -e "s|dev-certs/|${SYSCONFDIR}/lattice-ircd/certs/|g" \
	    -e "s|motd.example.txt|${SYSCONFDIR}/lattice-ircd/motd.txt|" \
	    -e "s|ircd-cert|lattice-ircd-cert|g" \
	    ${WRKSRC}/ircd.example.toml > ${WRKDIR}/ircd.toml
	${INSTALL_DATA} ${WRKDIR}/ircd.toml \
	    ${PREFIX}/share/examples/lattice-ircd/ircd.toml
	${INSTALL_DATA} ${WRKSRC}/motd.example.txt \
	    ${PREFIX}/share/examples/lattice-ircd/motd.txt
	${INSTALL_DATA_DIR} ${PREFIX}/share/doc/lattice-ircd
	${INSTALL_DATA} ${WRKSRC}/README.md \
	    ${PREFIX}/share/doc/lattice-ircd/README.md
	${INSTALL_DATA} ${WRKSRC}/SECURITY.md \
	    ${PREFIX}/share/doc/lattice-ircd/SECURITY.md
	${INSTALL_DATA} ${WRKSRC}/CHANGELOG.md \
	    ${PREFIX}/share/doc/lattice-ircd/CHANGELOG.md

.include <bsd.port.mk>
