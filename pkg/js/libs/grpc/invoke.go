package grpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/fullstorydev/grpcurl"
	"github.com/jhump/protoreflect/grpcreflect"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

// connConfig holds the low level knobs used to build a gRPC client connection.
// It is intentionally decoupled from the JS-facing Options struct so the dial
// logic stays independently testable.
type connConfig struct {
	plaintext          bool
	insecureSkipVerify bool
	serverName         string
	maxRecvMsgSize     int
}

// dialTarget builds a *grpc.ClientConn whose every connection is routed through
// nuclei's network policy. The host is validated up front and the actual dial
// is delegated to the execution's fastdialer via a custom context dialer, so
// IP/host denylists and RestrictLocalNetworkAccess are always enforced. The
// passthrough scheme guarantees the target is handed verbatim to our dialer
// (instead of gRPC's built in DNS resolver), keeping resolution and policy
// enforcement inside fastdialer.
func dialTarget(ctx context.Context, executionID, target string, cfg connConfig) (*grpc.ClientConn, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid grpc target %q (expected host:port): %w", target, err)
	}
	if host == "" {
		return nil, fmt.Errorf("grpc target host cannot be empty")
	}
	if executionID == "" {
		return nil, fmt.Errorf("grpc: refusing to dial without executionId")
	}
	if !protocolstate.IsHostAllowed(executionID, host) {
		return nil, protocolstate.ErrHostDenied.Msgf(host)
	}
	dialers := protocolstate.GetDialersWithId(executionID)
	if dialers == nil || dialers.Fastdialer == nil {
		return nil, fmt.Errorf("grpc: dialers not initialized for executionId %q", executionID)
	}

	contextDialer := func(dialCtx context.Context, addr string) (net.Conn, error) {
		return dialers.Fastdialer.Dial(dialCtx, "tcp", addr)
	}

	var creds credentials.TransportCredentials
	if cfg.plaintext {
		creds = insecure.NewCredentials()
	} else {
		serverName := cfg.serverName
		if serverName == "" {
			serverName = host
		}
		creds = credentials.NewTLS(&tls.Config{
			InsecureSkipVerify: cfg.insecureSkipVerify,
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS12,
		})
	}

	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithContextDialer(contextDialer),
	}
	if cfg.maxRecvMsgSize > 0 {
		opts = append(opts, grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(cfg.maxRecvMsgSize)))
	}
	_ = ctx // reserved for future dial-time hooks; connection is established lazily
	return grpc.NewClient("passthrough:///"+target, opts...)
}

// descriptorSource resolves the gRPC method/message schema either from a local
// compiled protoset file (read through the local-file-access allowlist) or, when
// no protoset is provided, from server reflection over the existing connection.
// The returned cleanup func must be called once the source is no longer needed.
func descriptorSource(ctx context.Context, executionID string, cc *grpc.ClientConn, protosetFile string) (grpcurl.DescriptorSource, func(), error) {
	noop := func() {}
	if strings.TrimSpace(protosetFile) != "" {
		// resolve through the local-file-access allowlist: unless -lfa is set,
		// only files inside the nuclei-templates directory are permitted.
		normalized, err := protocolstate.NormalizePathWithExecutionId(executionID, protosetFile)
		if err != nil {
			return nil, noop, fmt.Errorf("protoset path denied: %w", err)
		}
		data, err := os.ReadFile(normalized)
		if err != nil {
			return nil, noop, fmt.Errorf("failed to read protoset file: %w", err)
		}
		fds := &descriptorpb.FileDescriptorSet{}
		if err := proto.Unmarshal(data, fds); err != nil {
			return nil, noop, fmt.Errorf("failed to parse protoset file: %w", err)
		}
		src, err := grpcurl.DescriptorSourceFromFileDescriptorSet(fds)
		if err != nil {
			return nil, noop, fmt.Errorf("failed to build descriptor source from protoset: %w", err)
		}
		return src, noop, nil
	}

	refClient := grpcreflect.NewClientAuto(ctx, cc)
	cleanup := func() { refClient.Reset() }
	return grpcurl.DescriptorSourceFromServer(ctx, refClient), cleanup, nil
}

// invokeUnary invokes the given method over cc, marshaling the JSON request and
// formatting the JSON response. Both messages are dynamicpb messages: they
// implement protoreflect.ProtoMessage, so grpc's codec uses them directly and
// never wraps them through protobuf's legacy message adapter.
func invokeUnary(ctx context.Context, src grpcurl.DescriptorSource, cc *grpc.ClientConn, method, requestJSON string, headers []string) (string, error) {
	md, err := methodDescriptor(src, method)
	if err != nil {
		return "", err
	}

	resolver := descriptorResolver{src: src}
	in := dynamicpb.NewMessage(md.Input())
	body := strings.TrimSpace(requestJSON)
	if body == "" {
		body = "{}"
	}
	if err := (protojson.UnmarshalOptions{Resolver: resolver}).Unmarshal([]byte(body), in); err != nil {
		return "", fmt.Errorf("failed to parse request message: %w", err)
	}

	if len(headers) > 0 {
		ctx = metadata.NewOutgoingContext(ctx, grpcurl.MetadataFromHeaders(headers))
	}

	name := "/" + string(md.Parent().FullName()) + "/" + string(md.Name())
	if md.IsStreamingServer() {
		return invokeServerStream(ctx, cc, md, name, in, resolver)
	}

	out := dynamicpb.NewMessage(md.Output())
	if err := cc.Invoke(ctx, name, in, out); err != nil {
		return "", statusError(err)
	}
	return formatMessage(out, resolver)
}

// statusError renders a gRPC status error as "grpc status <code>: <message>",
// the text Invoke returned for a non-OK status before it sent dynamicpb
// messages. Other errors are returned unchanged.
func statusError(err error) error {
	if st, ok := status.FromError(err); ok {
		return fmt.Errorf("grpc status %s: %s", st.Code().String(), st.Message())
	}
	return err
}

// methodDescriptor resolves the method descriptor for a symbol of the given
// descriptor source. The symbol is looked up as a service so that both
// 'package.Service/Method' and 'package.Service.Method' resolve, and the
// result is unwrapped to the protoreflect descriptor the invoke path uses.
func methodDescriptor(src grpcurl.DescriptorSource, method string) (protoreflect.MethodDescriptor, error) {
	service, name, ok := strings.CutLast(method, "/")
	if !ok {
		service, name, ok = strings.CutLast(method, ".")
	}
	if !ok {
		return nil, fmt.Errorf("invalid method %q (expected 'package.Service/Method')", method)
	}

	sd, err := findDescriptor[protoreflect.ServiceDescriptor](src, service)
	if err != nil {
		return nil, err
	}
	md := sd.Methods().ByName(protoreflect.Name(name))
	if md == nil {
		return nil, fmt.Errorf("service %q does not include a method named %q", service, name)
	}
	return md, nil
}

// findDescriptor resolves a symbol of src and unwraps it to the protoreflect
// descriptor of type T.
func findDescriptor[T protoreflect.Descriptor](src grpcurl.DescriptorSource, name string) (T, error) {
	var zero T
	dsc, err := src.FindSymbol(name)
	if err != nil {
		return zero, err
	}
	return unwrapDescriptor[T](dsc, name)
}

// unwrapDescriptor returns the protoreflect descriptor of type T that a
// grpcurl descriptor wraps.
func unwrapDescriptor[T protoreflect.Descriptor](dsc any, name string) (T, error) {
	var zero T
	unwrapper, ok := dsc.(interface {
		Unwrap() protoreflect.Descriptor
	})
	if !ok {
		return zero, fmt.Errorf("%q has no protoreflect descriptor", name)
	}
	d, ok := unwrapper.Unwrap().(T)
	if !ok {
		return zero, fmt.Errorf("%q is a %T", name, unwrapper.Unwrap())
	}
	return d, nil
}

// invokeServerStream invokes a server-streaming method and returns the JSON of
// every response message, each formatted like a unary response and separated by
// a newline.
func invokeServerStream(ctx context.Context, cc *grpc.ClientConn, md protoreflect.MethodDescriptor, name string, in *dynamicpb.Message, resolver descriptorResolver) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	stream, err := cc.NewStream(ctx, &grpc.StreamDesc{StreamName: string(md.Name()), ServerStreams: true}, name)
	if err != nil {
		return "", statusError(err)
	}
	if err := stream.SendMsg(in); err != nil {
		return "", statusError(err)
	}
	if err := stream.CloseSend(); err != nil {
		return "", statusError(err)
	}

	var lines []string
	for {
		out := dynamicpb.NewMessage(md.Output())
		if err := stream.RecvMsg(out); err != nil {
			if err == io.EOF {
				break
			}
			return "", statusError(err)
		}
		line, err := formatMessage(out, resolver)
		if err != nil {
			return "", err
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n"), nil
}

// formatMessage renders a response message the way the previous jsonpb path
// did: default-valued fields included, indented with two spaces. protojson puts
// a space after a comma only some of the time, and picks which times from a
// hash of the binary, so the bytes are re-indented to keep the output stable
// from one build to the next.
func formatMessage(m proto.Message, resolver descriptorResolver) (string, error) {
	b, err := (protojson.MarshalOptions{EmitUnpopulated: true, Resolver: resolver}).Marshal(m)
	if err != nil {
		return "", fmt.Errorf("failed to format response message: %w", err)
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		return "", fmt.Errorf("failed to format response message: %w", err)
	}
	return buf.String(), nil
}

// descriptorResolver resolves message and extension types through the
// descriptor source, so an Any payload or an extension whose type exists only
// in server reflection or in the configured protoset still resolves, as it did
// through grpcurl's jsonpb resolver.
type descriptorResolver struct {
	src grpcurl.DescriptorSource
}

func (r descriptorResolver) FindMessageByName(name protoreflect.FullName) (protoreflect.MessageType, error) {
	return r.findMessage(string(name))
}

func (r descriptorResolver) FindMessageByURL(url string) (protoreflect.MessageType, error) {
	if i := strings.LastIndexByte(url, '/'); i >= 0 {
		url = url[i+1:]
	}
	return r.findMessage(url)
}

func (r descriptorResolver) FindExtensionByName(name protoreflect.FullName) (protoreflect.ExtensionType, error) {
	xd, err := findDescriptor[protoreflect.ExtensionDescriptor](r.src, string(name))
	if err != nil {
		return nil, err
	}
	return dynamicpb.NewExtensionType(xd), nil
}

func (r descriptorResolver) FindExtensionByNumber(message protoreflect.FullName, field protoreflect.FieldNumber) (protoreflect.ExtensionType, error) {
	dsc, err := r.src.FindSymbol(string(message))
	if err != nil {
		return nil, err
	}
	md, err := unwrapDescriptor[protoreflect.MessageDescriptor](dsc, string(message))
	if err != nil {
		return nil, protoregistry.NotFound
	}
	extensions := md.Extensions()
	for i := 0; i < extensions.Len(); i++ {
		if xd := extensions.Get(i); xd.Number() == field {
			return dynamicpb.NewExtensionType(xd), nil
		}
	}
	return nil, protoregistry.NotFound
}

func (r descriptorResolver) findMessage(name string) (protoreflect.MessageType, error) {
	md, err := findDescriptor[protoreflect.MessageDescriptor](r.src, name)
	if err != nil {
		// like grpcurl's resolver, fall back to the types linked into this
		// binary (well-known types such as google.protobuf.StringValue), which
		// a protoset or a reflection server may not include.
		if mt, gerr := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(name)); gerr == nil {
			return mt, nil
		}
		return nil, err
	}
	return dynamicpb.NewMessageType(md), nil
}

// describeSymbol returns the textual descriptor for a fully-qualified symbol.
func describeSymbol(src grpcurl.DescriptorSource, symbol string) (string, error) {
	dsc, err := src.FindSymbol(symbol)
	if err != nil {
		return "", err
	}
	return grpcurl.GetDescriptorText(dsc, src)
}
