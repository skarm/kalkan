# Architecture

This module is a library, with three intentionally public Go packages and no
standalone executable. Applications own startup, worker entry points and key
selection. The Java ZIP adapter uses `golang.org/x/text` for Unicode name
comparison. Applications supply the native library and vendor Java JARs at runtime.

## Package ownership

```text
kalkan/                              typed application API and shared input policy
├── ckalkan/                         public native SDK binding and process-wide serialization
│   └── internal/kalkancrypt/        private platform drivers and ABI calls
├── isolated/                        public native worker process client and RunWorker
└── internal/
    ├── javakalkan/                  Java adapter, subprocess lifetime, IPC and HTTP
    │   └── worker/                  embedded worker JAR and protocol generator
    │       └── src/kalkan/worker/   Java keys, trust, CMS, XML, OCSP, CRL and timestamps
    ├── certinfo/                    structured certificate attributes
    ├── cmsinput/                    DER/BER SignedData framing and content binding
    ├── peminput/                    strict single-block PEM decoding
    ├── soap/                        SOAP namespaces, envelope framing and sizing
    ├── httpinput/                   shared HTTP endpoint syntax
    ├── fileinput/                   bounded, cancellable file reads
    ├── certsig/                     Go certificate and OCSP signature verification
    │   └── internal/gogost/         retained upstream verification primitives
    ├── nativebytes/                 shared native text terminator handling
    └── testfixture/                 test-only SDK assets and independent fixture parsing
```

`internal` directories enforce implementation visibility. In particular, the
native driver is private to `ckalkan`, and the retained GoGOST primitives are
private to `certsig`. The source layout under `worker/src/kalkan/worker` follows
Java package names. These levels do
not introduce extra Go dispatch layers.

The production dependencies are:

```mermaid
flowchart TD
    isolated --> kalkan
    isolated --> ckalkan
    isolated --> soap[internal/soap]
    kalkan --> soap
    javakalkan --> soap
    kalkan --> ckalkan
    kalkan --> javakalkan[internal/javakalkan]
    kalkan --> certsig[internal/certsig]
    kalkan --> nativebytes[internal/nativebytes]
    ckalkan --> nativebytes
    ckalkan --> abi[ckalkan/internal/kalkancrypt]
    abi --> nativebytes
    kalkan --> certinfo
    kalkan --> cmsinput
    javakalkan --> cmsinput
    kalkan --> peminput
    javakalkan --> peminput
    kalkan --> httpinput
    javakalkan --> httpinput
    kalkan --> text
    kalkan --> fileinput
    javakalkan --> fileinput
    javakalkan --> ckalkan
    javakalkan --> text[golang.org/x/text]
    javakalkan --> worker[internal/javakalkan/worker]
    certsig --> gost[internal/certsig/internal/gogost]
```

`testfixture` has no production callers. Both backends implement one context-aware
interface using domain requests. Only the native adapter translates signing
and verification options into SDK flags. The Java bridge reuses the public output limit error
from `ckalkan`. Certificate metadata on the Java path uses
one parsed certificate per request and reads identifiers from individual
subject attributes.

## Root client and backend boundary

`Open` applies options, validates configuration and trust options, then creates
a backend. Java snapshots trust files before worker startup. After initialization
the client loads explicitly trusted certificates. Failed setup closes the created
session. Each `Client` owns a call gate and diagnostics. The backend
owns SDK state and successfully loaded trust. The native backend also owns
the certificate PEM cache and checks the expanded size before encoding.
Java reads metadata directly from DER. Both backends return structured
certificate information. Both derive IIN and BIN from individual DER subject
attributes. Each observed native call uses a temporary handle that
shares the session state and owns its recorder. The native signer loop uses
one rule for both diagnostics and control flow. A missing signer ends the list
normally only after at least one certificate has been read. CMS and XML
supply their own end codes. Native lookups record outcomes under the gate.
After release, `observation.go` publishes them, including a final observation
if subsequent parsing or cancellation failed. Java extracts the complete list
of CMS or XML signer certificates in one request.

- `backend.go` defines session ownership and the typed `backend` interface.
  Both adapters must satisfy the common method set at compile time. The client
  checks session health under the call gate before dispatch, including calls
  handled locally in Go. Native Go OCSP requires an optional trust snapshot.
  Diagnostics use the optional per-call recorder for native SDK reads.
- The root client passes a validation time and a ZIP output plan to the adapter.
  Native calls use Unix seconds and separate directory and name arguments.
  Java receives an optional millisecond instant and the exact destination path.
  This preserves explicit epoch timestamps and filesystem resolution of `link/..`.
- `backend_native.go` opens `ckalkan`, restores trust after key-store changes and
  supplies issuer candidates for Go OCSP.
- `backend_java.go` configures the Java adapter, maps domain requests to Java requests
  and translates Java input errors to the public input-error sentinel.
- `ocsp_client.go` snapshots issuer candidates and validates the chain under the client call
  gate. It does not inspect native backend fields. The client disables
  revocation for this step. Authenticated OCSP HTTP runs in Go after
  the gate is released.

The root API is organized by cryptographic operation rather than technical
layers. Public requests and results stay with their consumers. Shared `Source`
values describe presence, encoding and ownership; they do not read CMS files.

- `cms.go` coordinates signing and verification; `cms_input.go` owns CMS input
  normalization and bounded CMS file reads, including inputs used for certificate
  and timestamp extraction. Both extraction methods use `cmsExtractionInput`
  to read a file once before acquiring the call gate. CMS verification retains
  its own file semantics. The signing backend accepts a prepared CMS request.
  Explicit append reads each payload file once. Both adapters share the DER
  mode and content checks. Native detached verification and signing use the
  same bytes under one gate. Java authenticates previous signers in the worker.
- `xml.go` coordinates XML/WS-Security operations;
  `xml_policy.go` owns XML structure, SOAP binding and permitted transforms.
  WSSE signing checks the unsigned envelope using the same body policy as
  verification. The Java adapter also checks the signed result before release.
- `zip.go` coordinates ZIP operations; `zip_policy.go` owns output validation and
  atomic publication.
- Certificate metadata, certificate parsing, endpoint policy, limits and
  diagnostics have their own existing cohesive files in the same package.

These are file-level responsibility boundaries, not new packages. Keeping them
in the root package preserves request types, errors and methods without adapter
layers or duplicate models.

## Native runtime

`ckalkan` owns the single active native client slot, process-wide mutex, status
conversion, output buffer growth and safety limits. The SDK has process-global
keys, trust, XML state, endpoints and last-error state; this serialization is a
runtime requirement.

The private `clientContext` contract covers all operations used by `ckalkan.Client`.
The compiler checks both the real context and the test implementation.
Opening and closing run under the process mutex. A successful open claims
the process slot. The first close attempt clears the client context. A failed
unload leaves the process slot poisoned, so a later close cannot release it.
Each operation checks client state under the same mutex before dispatch.

`ckalkan/internal/kalkancrypt.Context` makes one ABI attempt and dispatches to a
platform driver. Linux/amd64+cgo uses `dlopen` and the C function table;
Windows/amd64 uses the DLL function table. Other builds select the unavailable
driver. Drivers own platform memory, pointer lifetimes and ABI conversions;
`ckalkan` owns retries and interpretation of the returned status. Combining those
responsibilities would obscure native memory safety and lifecycle tests.

## Worker lifetimes and protocols

`isolated` runs the application's worker entry point and calls the public root
API in a separate process. It transports public requests, results, errors and
observations. Its config, operation codec, result codec, frame transport and
platform standard-stream handling remain local to the package. It does not
require another public executable package.

The Java ZIP adapter keeps original names and payloads in `zipContents`.
Its normalized index checks duplicates and file/directory conflicts across input
sources and generated metadata. The signed manifest uses original names.
The client checks the output and completes atomic publication before reporting
the outcome of SignZIP.

The adapter keeps input decoding, regular file reads and the shared HTTP, CRL
and ZIP size cap in `input.go`. The revocation source selection, directory
traversal and CRL framing live in `crl_input.go`. The HTTP transport in
`network.go` applies URL policy at fetch time.

The Java adapter owns a persistent JVM. In `internal/javakalkan`, `client.go`
owns startup, shutdown and cancellation. A canceled in-flight request ends the
session. The original caller receives the context error and subsequent calls
receive `ErrJavaWorkerFailed`. `worker/protocol.txt` defines the version, status codes, callbacks,
limits, enum values, signer selectors and typed request and response fields. Generated Go and Java bindings share this layout. A malformed
response ends the session. Operation decoders bind returned CMS content to the
original DER or BER input, check the inserted XML signature's position, parent and unique reference target, and
validate the optional certificate and OCSP fields. Unsupported profiles and
input errors leave the session usable. The Go adapter splits local CRL files
into individual DER objects before handing one PEM block per CRL to Java.
`worker.Prepare` writes the embedded worker JAR
to a private session directory. Closing the client removes that directory.

For CMS and ZIP signing, `cmsinput.Document` compares the original and returned
DER sets. Exactly one signer must be added. Signer multiplicity matters, even
when records have identical bytes. Earlier certificates and CRLs must survive
reordering. A stale success response ends the worker session before publication.

The worker implementations have different contracts. Native isolation transports
Go requests and observations; Java uses its embedded opcode protocol and host
callbacks for HTTP. Their cancellation and close behavior also differ. They do
not share a generalized process framework.

Java's `Session` decodes operations and delegates to keys, trust validation, CMS,
XML and timestamp components. Network access returns to Go, where destination
policy, request cancellation, proxy configuration and response limits apply.
`CertificateParser` reads one DER certificate for trust loading, standalone
validation and XML signer resolution. `ValidatedChain` separates the trusted
anchor from the path whose members require revocation checks. Direct trust
uses an empty path after applying the requested time policy.
`XmlSignatureProfile` validates placement before signing and rechecks the
serialized result using each signature's own embedded certificate. It tracks
the original signature values in DOM order even for non-UTF-8 inputs. The
Go decoder independently compares the old values for UTF-8 documents.
Configured XML dependencies initialize during `Open`. Provider-only sessions skip XML initialization.

## Testing and compatibility

Tests follow the owning package. SDK-independent fakes exercise boundaries;
native and Java SDK tests verify actual cryptographic behavior. Root backend
compatibility tests run the same source semantics through both SDKs. See
[Testing](TESTING.md) for the environment variables and test categories.

A structural change must preserve all three public packages, build constraints,
source ownership, error identities, call serialization and operation semantics.
Keep platform ABI tests, native guard-page tests, cryptographic negative controls,
worker cancellation tests and fuzz targets at their existing boundaries.
