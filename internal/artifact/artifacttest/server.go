// Package artifacttest is an in-process fake of the dashboard's Artifacts
// service for tests: it stores artifacts in memory, checks tokens, chunk
// sizes and trailers like the real one and can inject failures.
package artifacttest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Artifact is a stored artifact.
type Artifact struct {
	Info        *agentv1.ArtifactInfo
	Data        []byte
	SHA256      string
	ContentSize int64
}

// Server implements agentv1.ArtifactsServer.
type Server struct {
	agentv1.UnimplementedArtifactsServer

	mu        sync.Mutex
	artifacts map[string]*Artifact
	// tokens: artifact id -> direction ("up"/"down") -> valid token.
	tokens map[string]map[string]string
	// fail: the next N calls fail with the given code (before any data,
	// or after AfterBytes payload bytes for downloads).
	failures []Failure
	// Calls counts Upload/Download calls.
	Uploads, Downloads int
	// Offsets records the offsets of download requests.
	Offsets []int64
}

// Failure is an injected failure.
type Failure struct {
	Download   bool
	Code       codes.Code
	AfterBytes int // downloads: fail after sending this many payload bytes
}

// New creates an empty server.
func New() *Server {
	return &Server{artifacts: map[string]*Artifact{}, tokens: map[string]map[string]string{}}
}

// Allow makes token valid for (artifact, direction "up" or "down").
func (s *Server) Allow(id, dir, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens[id] == nil {
		s.tokens[id] = map[string]string{}
	}
	s.tokens[id][dir] = token
}

// Put stores an artifact (as if uploaded before).
func (s *Server) Put(id string, info *agentv1.ArtifactInfo, data []byte, contentSize int64) {
	h := sha256.Sum256(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.artifacts[id] = &Artifact{Info: info, Data: data, SHA256: hex.EncodeToString(h[:]), ContentSize: contentSize}
}

// Get returns a stored artifact (nil if missing).
func (s *Server) Get(id string) *Artifact {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.artifacts[id]
}

// Fail queues an injected failure.
func (s *Server) Fail(f Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, f)
}

func (s *Server) nextFailure(download bool) *Failure {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, f := range s.failures {
		if f.Download == download {
			s.failures = append(s.failures[:i], s.failures[i+1:]...)
			return &f
		}
	}
	return nil
}

func (s *Server) checkToken(id, dir, tok string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if want := s.tokens[id][dir]; want == "" || want != tok {
		return status.Error(codes.Unauthenticated, "token rejected")
	}
	return nil
}

// Upload implements agentv1.ArtifactsServer.
func (s *Server) Upload(stream grpc.ClientStreamingServer[agentv1.UploadRequest, agentv1.UploadResponse]) error {
	s.mu.Lock()
	s.Uploads++
	s.mu.Unlock()
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	h := first.GetHeader()
	if h == nil {
		return status.Error(codes.InvalidArgument, "header expected")
	}
	if err := s.checkToken(h.GetArtifactId(), "up", h.GetToken()); err != nil {
		return err
	}
	if f := s.nextFailure(false); f != nil {
		return status.Error(f.Code, "injected")
	}
	if a := s.Get(h.GetArtifactId()); a != nil {
		return status.Error(codes.AlreadyExists, "artifact complete")
	}
	sum := sha256.New()
	var data []byte
	for {
		m, err := stream.Recv()
		if err == io.EOF {
			return status.Error(codes.InvalidArgument, "no trailer")
		}
		if err != nil {
			return err
		}
		switch {
		case m.GetTrailer() != nil:
			t := m.GetTrailer()
			got := hex.EncodeToString(sum.Sum(nil))
			if t.GetSizeBytes() != int64(len(data)) || t.GetSha256() != got || (h.GetSizeBytes() > 0 && h.GetSizeBytes() != int64(len(data))) {
				return status.Error(codes.DataLoss, "trailer mismatch")
			}
			if _, err := stream.Recv(); err != io.EOF {
				return status.Error(codes.InvalidArgument, "data after trailer")
			}
			s.mu.Lock()
			s.artifacts[h.GetArtifactId()] = &Artifact{Info: proto.Clone(h.GetInfo()).(*agentv1.ArtifactInfo), Data: data, SHA256: got, ContentSize: t.GetContentSizeBytes()}
			s.mu.Unlock()
			return stream.SendAndClose(&agentv1.UploadResponse{ArtifactId: h.GetArtifactId(), SizeBytes: int64(len(data)), Sha256: got})
		case m.GetHeader() != nil:
			return status.Error(codes.InvalidArgument, "second header")
		default:
			if len(m.GetChunk()) > 1<<20 {
				return status.Error(codes.InvalidArgument, "chunk too big")
			}
			sum.Write(m.GetChunk())
			data = append(data, m.GetChunk()...)
		}
	}
}

// Download implements agentv1.ArtifactsServer.
func (s *Server) Download(req *agentv1.DownloadRequest, stream grpc.ServerStreamingServer[agentv1.DownloadResponse]) error {
	s.mu.Lock()
	s.Downloads++
	s.Offsets = append(s.Offsets, req.GetOffset())
	s.mu.Unlock()
	if err := s.checkToken(req.GetArtifactId(), "down", req.GetToken()); err != nil {
		return err
	}
	a := s.Get(req.GetArtifactId())
	if a == nil {
		return status.Error(codes.NotFound, "no such artifact")
	}
	if req.GetOffset() > int64(len(a.Data)) || req.GetOffset() < 0 {
		return status.Error(codes.OutOfRange, "offset beyond size")
	}
	f := s.nextFailure(true)
	if f != nil && f.AfterBytes == 0 {
		return status.Error(f.Code, "injected")
	}
	if err := stream.Send(&agentv1.DownloadResponse{Msg: &agentv1.DownloadResponse_Header{Header: &agentv1.DownloadHeader{
		ArtifactId: req.GetArtifactId(), Info: a.Info, SizeBytes: int64(len(a.Data)), Sha256: a.SHA256,
		ContentSizeBytes: a.ContentSize, Offset: req.GetOffset(),
	}}}); err != nil {
		return err
	}
	sent := 0
	for off := int(req.GetOffset()); off < len(a.Data); off += 1 << 20 {
		end := min(off+1<<20, len(a.Data))
		if f != nil && sent+(end-off) > f.AfterBytes {
			end = off + (f.AfterBytes - sent)
			if end > off {
				if err := stream.Send(&agentv1.DownloadResponse{Msg: &agentv1.DownloadResponse_Chunk{Chunk: a.Data[off:end]}}); err != nil {
					return err
				}
			}
			return status.Error(f.Code, "injected")
		}
		if err := stream.Send(&agentv1.DownloadResponse{Msg: &agentv1.DownloadResponse_Chunk{Chunk: a.Data[off:end]}}); err != nil {
			return err
		}
		sent += end - off
	}
	return nil
}

// Start serves s on a local listener (plain gRPC; the real one uses mTLS)
// and returns a client connection factory for artifact.NewClient.
func (s *Server) Start(t testing.TB) func(context.Context) (agentv1.ArtifactsClient, error) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer()
	agentv1.RegisterArtifactsServer(g, s)
	go g.Serve(lis)
	t.Cleanup(g.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	cl := agentv1.NewArtifactsClient(conn)
	return func(context.Context) (agentv1.ArtifactsClient, error) { return cl, nil }
}
