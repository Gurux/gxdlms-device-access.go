# Gurux DLMS DeviceAccess for Go

The library provides cancelable connection management, association discovery and
XML caching, attribute reads and writes, COSEM methods, list operations, selective
profile reads, compact-data capture and decoding, readout, firmware transfer,
and certificate generation/export.
It is a library; applications supply a transport and their own device settings.

## Compression and raw transport

`NewReader` installs the [Gurux V.44 codec](https://github.com/Gurux/gxcompression-go)
when the client has no compression handler. It preserves the configured algorithm.
To enable V.44 for a compatible meter, call
`client.CompressionOptions().SetAlgorithm(enums.CompressionV44)` and check its error.

Use `PrepareTransport(ctx)` for media initialization without a DLMS handshake.
`ExecuteRawTransport(ctx, exchange)` opens closed media directly and passes it to
the callback under the session gate. Call `PrepareTransport` first if you need
Mode E negotiation. The callback manages buffering and receive deadlines.
Use a separate reader for raw exchanges and associated DLMS operations.

## Build locally

Go 1.26.0 or newer is required. Dependencies resolve from published modules.
Create class 62 targets with `deviceaccess.NewGXDLMSCompactData(ln, sn)`
and use the reader's dedicated compact data methods. See the
[porting notes](docs/porting.md) for known short name and certificate issues.

```powershell
go test ./...
go vet ./...
go build ./...
```

`gxnet-go` and `gxserial-go` implement compatible transports and are selected by
the application, rather than imported by this library. A small `Media` interface
allows other transports to provide the same cancellation and buffering contract.

## Read an attribute

```go
package example

import (
    "context"

    deviceaccess "github.com/Gurux/gxdlms-device-access.go"
    dlms "github.com/Gurux/gxdlms-go"
    "github.com/Gurux/gxdlms-go/enums"
    "github.com/Gurux/gxdlms-go/objects"
)

// ReadValue accepts a caller-owned transport, such as *gxnet.GXNet.
func ReadValue(ctx context.Context, media deviceaccess.Media) (any, error) {
    client, err := dlms.NewGXDLMSSecureClient(
        true, 16, 1, enums.AuthenticationNone, nil, enums.InterfaceTypeWRAPPER,
    )
    if err != nil {
        return nil, err
    }
    reader, err := deviceaccess.NewReader(client, media, nil)
    if err != nil {
        return nil, err
    }
    defer reader.Dispose(context.Background())

    options := deviceaccess.DefaultConnectOptions()
    options.ReadAssociationView = false
    if err := reader.Connect(ctx, &options); err != nil {
        return nil, err
    }
    target, err := objects.NewGXDLMSData("0.0.96.1.0.255", 0)
    if err != nil {
        return nil, err
    }
    // Skip local rights checking for this manually constructed object.
    return reader.Read(ctx, target, 2, false)
}
```

Use `DefaultReaderOptions`, `DefaultConnectOptions`, or
`DefaultImageUpdateOptions` before overriding fields. Passing nil chooses
defaults; a supplied options struct is copied literally. Durations use
`time.Duration`, rather than C# integer milliseconds.

## Sessions and cancellation

- Each reader serializes protocol generation and I/O with a cancelable session
  gate. The client and media must not be shared with other active readers or used
  concurrently outside the reader. Callbacks must not invoke reader operations.
- `Connect` performs SNRM where applicable, AARQ/HLS, optional public invocation
  counter synchronization, and optional association discovery. An open accepted
  transport is reused. `InitializeConnection` omits discovery.
- `EnsureAssociationView(ctx, force)` discovers objects independently of whether
  manually supplied objects exist. Set `AssociationViewLoaded` only for an
  already discovered view. `GetAssociationView` optionally loads/saves an XML cache.
- Each complete response has one deadline, including all fragments. Only explicit
  rejected responses are retried, with a bounded attempt count; timeouts are
  never retransmitted. Transport failure, timeout, cancellation during an
  exchange, and disconnect-mode responses invalidate the session.
- `Close` releases the connection and closes media, allowing another `Connect`.
  `Dispose` is terminal. Neither disposes caller-owned media. Cleanup gets a
  separate bounded context so caller cancellation cannot strand the transport.
- `ReaderOptions.OnModeE` delegates serial configuration and IEC recovery to the
  application. `ModeEInitialize` requests 300 baud/7E1 before opening;
  `ModeESwitch` requests negotiated baud/8N1. A custom `InitializeMedia` callback
  can replace optical initialization entirely.

## Operations

`Read`, `Write`, `WriteCurrent`, `Method`, `ReadList`, `WriteList`, and selective
profile operations accept optional local-access overrides. For example:

```go
value, err := reader.Read(ctx, target, 2)
err = reader.Write(ctx, target, 2, uint32(123))
result, err := reader.Method(ctx, target, 1, int8(0), enums.DataTypeInt8, false)
```

The meter always enforces its own permissions. Local denials satisfy
`errors.Is(err, deviceaccess.ErrAccessDenied)`. Meter result codes are available
through `errors.As` with `*deviceaccess.ProtocolError`.

`Write` accepts a **wire value**, updates the cached attribute only after meter
acceptance, and then applies the object's normal read-side conversion. For scaled
registers this differs from the C# candidate-value overload, which accepts UI
values. `WriteCurrent` uses the object's own encoder for its cached value.
List operations validate every local permission before transmitting anything;
multiple remote writes are not transactional.

`ReadAll` connects, discovers or loads an XML cache, reads metadata and values, saves XML,
and closes. Per-attribute meter errors are traced and skipped; transport failures
and cancellation stop the readout. Profiles have separate entry/range methods.
`ReadCompactData` reads compact capture definitions, templates and buffers and
returns decoded rows; `GetCompactData` also traces them. Capture/reset methods
support meters exposing those COSEM actions.

## Firmware and certificates

`ImageUpdate` supports identification/size-checked resume, missing-block retries,
verification, activation, reconnecting during activation, phase deadlines, and
progress callbacks. Start from `DefaultImageUpdateOptions`. Completion is reported
only after all requested phases are confirmed by the meter.

`GenerateCertificates` creates client keys, requests meter keys/CSRs, invokes a
Gurux-compatible signing HTTP service, imports certificates and verifies meter
exports. An empty endpoint selects `DefaultCertificateServiceAddress`.
`ExportMeterCertificates` saves the meter's certificates and closes the session.
Generation leaves it open. Call these only when the application intends the
corresponding key, signing-service and meter changes. Cancellation may leave
partially completed files or meter changes.

Signing requests have complete-operation timeouts, bounded response bodies and
CSR/public-key binding checks. Client private keys are PKCS#8 PEM files created
with mode 0600; actual Windows access control follows the containing directory.
Tests use local HTTP servers and simulated meters and never request public signing.

## Localization and compatibility

New diagnostics use full English catalog messages and the current Gurux locale.
English is the documented fallback for locales without registered translations.
Applications may register translations using `golang.org/x/text/message.SetString`
with the full English message from `messages.go` as the catalog key.

C# synchronous/asynchronous overloads become one context-aware Go method.
`GXDLMSReader`, `GXDLMSReaderOptions`, `GXDLMSConnectOptions`, and firmware options
have aliases for familiar naming. [Porting notes](docs/porting.md) describe the
remaining dependency limitations and the exact API mapping.

## License

GPL-2.0-only or a separate commercial license granted by Gurux Ltd.
See [LICENSE](LICENSE) and the [commercial reference](LICENSES/LicenseRef-Gurux-Commercial).
