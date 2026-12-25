# Java worker

The module embeds `worker.jar` containing only our own classes. Each client
writes a private copy, starts Java 17+ and supplies the provider and optional
XML dependencies on the classpath. Closing the client removes the copy.

After changing Java sources or `protocol.txt`, run `make java-worker` from
the repository root with Python 3, Go, Temurin 17.0.14+7 and both
`KALKANCRYPT_JAVA_PROVIDER` and `KALKANCRYPT_JAVA_XML_LIBRARIES` set.
`JAVAC` can override the compiler path. Commit the generated Go and Java
bindings, JAR and `worker.sha256` together. The Go test checks the digest
without requiring a JDK. CI rebuilds the artifacts with the same pinned Temurin compiler
targeting Java 17 and checks the tracked files for changes before SDK tests.
The archive uses sorted uncompressed entries with fixed metadata.

The worker separates responsibilities:

- `Main` hands the original standard streams to `Protocol`.
- `Protocol` owns binary framing, response size limits and callbacks to Go; `Arguments` and `Failure` define the shared argument/error contract. The crypto classes use `EvidenceFetcher` for revocation and timestamp requests; URL policy and HTTP transport remain in Go.
- `Session` initializes the provider, routes operations and owns the per-client components.
- `KeyStoreState` owns private keys and their certificate chains. Loading a keystore leaves trusted certificates unchanged.
- `CertificateValidation` owns trusted certificates, PKIX path building, revocation policy and the per-operation evidence cache. `CertificateWithoutTimeCheck` adapts certificates for explicit validity-check opt-out. `OcspValidation` checks responses and responder authorization; `CrlValidation` selects and checks applicable CRLs.
- `CmsOperations` signs, verifies and extracts CMS data. `CmsSupport` handles signer ordering, certificate selection and signed attributes; `TimestampOperations` requests and validates signature timestamps. `CryptoSupport` contains shared algorithm selection and ASN.1 parsing.
- `XmlOperations` coordinates XML/WSSE operations behind `XmlSupport`. `XmlDocument` owns safe DOM parsing, IDs and placement; `XmlSignatures` owns signature structure, signer selection and cryptographic verification. Provider-only sessions leave XML support unloaded.

The process protocol is private to this Go module and its embedded worker. The parent Go package keeps process lifetime in `client.go`, frame encoding and callbacks in `protocol.go`, bounded reads in `input.go`, and HTTP in `network.go`. It owns both test layers: `*_sdk_test.go` uses the public API from external package `javakalkan_test`; SDK-independent tests exercise transport framing, cancellation and file/network behavior from package `javakalkan`. Shared fixtures remain in `internal/testfixture`.

The `kalkan-java/8` handshake identifies the private protocol.
`protocol.txt` defines the version, limits, statuses, trust roles, revocation modes,
canonicalization codes, signer selectors, network callback and
operations. Operation rows list the opcode and name, followed by typed inputs,
`->` and typed outputs. Optional rules after `|` authorize callbacks in Go.
Without rules an operation is offline. `session` uses the session revocation
mode, `validation` uses the request mode, `append` requires existing CMS, and
`timestamp` requires a timestamp request and permits TSA chain validation.
An unexpected method or payload terminates the worker before HTTP. Update the version in the schema when field meanings
change. The generator produces both bindings. Output fields require nonempty
values unless their type ends in `?`. The Go reader validates UTF-8 before
decoding textual replies, errors and callback arguments. Invalid frames or
inconsistent operation results terminate the session. Operation decoders validate
CMS mode and content, XML signature structure, DER certificates and requested
OCSP output before returning a successful result. Signature authentication
remains in the worker. The worker emits signed XML 1.0 in UTF-8.
SignXML returns the document, the number of signatures before signing and the
zero-based position of the inserted signature in document order. SignWSSE
always inserts the only signature. The reader checks the new reference and
parent independently of earlier signatures. Input errors
and unsupported profiles are recoverable. The SOAP policy runs before signing
and after decoding the result. A policy rejection leaves the process usable.

Frames use big-endian signed 32-bit opcodes or status codes, field counts and
byte lengths. Text and secrets use strict UTF-8. Integers use decimal ASCII,
booleans use `0` and `1`, and instants use signed decimal Unix milliseconds.
An empty instant selects the current time. Zero selects the epoch.
A certificate list uses one DER field per signer, in order, up to 64.
Network callbacks allow 8192 bytes for a URL and 65536 for a request body.
Failed fetches return a FetchStatus and an empty body. The worker maps URL, policy and size errors to invalid arguments and uses fixed diagnostic text.
The worker checks limits before writing a frame so oversized requests fail
without terminating the session.

Use four-space indentation, explicit imports and braces for control-flow bodies. Keep protocol argument decoding in the dispatch layer, and name the stages of cryptographic operations in separate methods. Request records group related options.

Format Java sources with [google-java-format 1.36.1](https://github.com/google/google-java-format/releases/tag/v1.36.1) in AOSP mode. From the repository root, run `make fmt-java` with the formatter on `PATH`, or provide its command explicitly:

```sh
make fmt-java JAVA_FORMAT='java -jar /path/to/google-java-format-1.36.1-all-deps.jar'
```

The formatter is a development tool and is not required to build or run the worker.
