package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"os"
	"testing"
	"time"

	pc "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestVerifyCertChain(t *testing.T) {
	tests := []struct {
		name      string
		customize func(leaf, intermediate, root *x509.Certificate)
		mutate    func(ca *v1.CertificateAuthority)
		valid     bool
	}{
		{
			name:  "historical timestamping chain",
			valid: true,
		},
		{
			name: "historical code signing chain",
			customize: func(leaf, intermediate, root *x509.Certificate) {
				leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
			},
			valid: true,
		},
		{
			name: "CA certificate first",
			mutate: func(ca *v1.CertificateAuthority) {
				ca.CertChain.Certificates = ca.CertChain.Certificates[1:]
			},
			valid: true,
		},
		{
			name: "root only",
			mutate: func(ca *v1.CertificateAuthority) {
				ca.CertChain.Certificates = ca.CertChain.Certificates[2:]
			},
			valid: true,
		},
		{
			name: "invalid end entity signature",
			mutate: func(ca *v1.CertificateAuthority) {
				raw := ca.CertChain.Certificates[0].RawBytes
				raw[len(raw)-1] ^= 1
			},
		},
		{
			name: "invalid intermediate signature",
			mutate: func(ca *v1.CertificateAuthority) {
				raw := ca.CertChain.Certificates[1].RawBytes
				raw[len(raw)-1] ^= 1
			},
		},
		{
			name: "path length constraint",
			customize: func(leaf, intermediate, root *x509.Certificate) {
				root.MaxPathLen = 0
				root.MaxPathLenZero = true
			},
		},
		{
			name: "parent not yet valid at end entity not before",
			customize: func(leaf, intermediate, root *x509.Certificate) {
				intermediate.NotBefore = leaf.NotBefore.Add(30 * time.Minute)
			},
		},
		{
			name: "incorrect chain order",
			mutate: func(ca *v1.CertificateAuthority) {
				certs := ca.CertChain.Certificates
				certs[0], certs[1] = certs[1], certs[0]
			},
		},
		{
			name: "empty chain",
			mutate: func(ca *v1.CertificateAuthority) {
				ca.CertChain.Certificates = nil
			},
		},
		{
			name: "malformed certificate",
			mutate: func(ca *v1.CertificateAuthority) {
				ca.CertChain.Certificates[0].RawBytes = []byte("not a certificate")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca := newTestCertificateAuthority(t, tt.customize)
			if tt.mutate != nil {
				tt.mutate(ca)
			}
			for _, verbose := range []bool{false, true} {
				valid, output := captureVerifyOutput(t, func() bool {
					return VerifyCertChain(ca, verbose)
				})
				assert.Equal(t, tt.valid, valid, "verbose=%t", verbose)
				if tt.valid {
					assert.Empty(t, output, "verbose=%t", verbose)
				} else {
					assert.NotEmpty(t, output, "verbose=%t", verbose)
				}
			}
		})
	}
}

func TestVerifyCmdSilentSuccess(t *testing.T) {
	ca := newTestCertificateAuthority(t, nil)
	older := newTestCertificateAuthority(t, nil)
	older.ValidFor.Start = timestamppb.New(ca.ValidFor.Start.AsTime().Add(-30 * time.Minute))
	b, err := protojson.Marshal(&v1.TrustedRoot{
		CertificateAuthorities: []*v1.CertificateAuthority{ca, older},
		TimestampAuthorities:   []*v1.CertificateAuthority{ca},
	})
	require.NoError(t, err)

	for _, verbose := range []bool{false, true} {
		valid, output := captureVerifyOutput(t, func() bool {
			err = VerifyCmd(b, verbose)
			return err == nil
		})
		assert.NoError(t, err, "verbose=%t", verbose)
		assert.True(t, valid, "verbose=%t", verbose)
		assert.Empty(t, output, "verbose=%t", verbose)
	}
}

func newTestCertificateAuthority(t *testing.T, customize func(leaf, intermediate, root *x509.Certificate)) *v1.CertificateAuthority {
	t.Helper()
	notBefore := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test organization"},
			CommonName:   "Timestamp signer",
		},
		NotBefore:   notBefore,
		NotAfter:    notBefore.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	intermediate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Organization: []string{"Test organization"},
			CommonName:   "Intermediate",
		},
		NotBefore:             notBefore.Add(-24 * time.Hour),
		NotAfter:              notBefore.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          []byte{2},
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{
			Organization: []string{"Test organization"},
			CommonName:   "Root",
		},
		NotBefore:             notBefore.AddDate(-1, 0, 0),
		NotAfter:              notBefore.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          []byte{3},
	}
	if customize != nil {
		customize(leaf, intermediate, root)
	}

	templates := []*x509.Certificate{leaf, intermediate, root}
	keys := make([]ed25519.PrivateKey, len(templates))
	certs := make([]*pc.X509Certificate, len(templates))
	for i := range keys {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		keys[i] = key
	}
	for i, template := range templates {
		parent := i + 1
		if parent == len(templates) {
			parent = i
		}
		der, err := x509.CreateCertificate(rand.Reader, template, templates[parent], keys[i].Public(), keys[parent])
		require.NoError(t, err)
		certs[i] = &pc.X509Certificate{RawBytes: der}
	}

	return &v1.CertificateAuthority{
		Subject: &pc.DistinguishedName{
			Organization: root.Subject.Organization[0],
			CommonName:   root.Subject.CommonName,
		},
		CertChain: &pc.X509CertificateChain{Certificates: certs},
		ValidFor: &pc.TimeRange{
			Start: timestamppb.New(notBefore.Add(time.Hour)),
			End:   timestamppb.New(leaf.NotAfter),
		},
	}
}

func captureVerifyOutput(t *testing.T, verify func() bool) (bool, string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	defer reader.Close()
	defer writer.Close()

	stdout := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = stdout }()

	valid := verify()
	require.NoError(t, writer.Close())
	output, err := io.ReadAll(reader)
	require.NoError(t, err)
	return valid, string(output)
}
