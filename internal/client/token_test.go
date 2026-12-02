package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func TestExchange(t *testing.T) {
	t.Run("sends the web identity token and returns the access token", func(t *testing.T) {
		var got map[string]string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Errorf("decode request: %v", err)
			}
			_, _ = w.Write([]byte(`{"access_token":"access","expires_in":600}`))
		}))
		defer server.Close()

		token, lifetime, err := Exchange(context.Background(), server.Client(), server.URL, "jwt", "terraform")
		if err != nil {
			t.Fatal(err)
		}
		if token != "access" || lifetime != 10*time.Minute {
			t.Errorf("got %q for %v, want access for 10m", token, lifetime)
		}
		want := map[string]string{
			"grant_type":         "urn:ietf:params:oauth:grant-type:token-exchange",
			"subject_token":      "jwt",
			"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
			"tfy_subject":        "virtual_account:terraform",
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("request %s = %q, want %q", k, got[k], v)
			}
		}
	})

	t.Run("never follows a redirect, which would resend the web identity token", func(t *testing.T) {
		var followed atomic.Bool
		elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Store(true) }))
		defer elsewhere.Close()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
		}))
		defer server.Close()

		_, _, err := Exchange(context.Background(), server.Client(), server.URL, "jwt", "terraform")
		if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
			t.Errorf("got %v, want an HTTP 307 error", err)
		}
		if followed.Load() {
			t.Error("the redirect was followed")
		}
	})

	t.Run("keeps the web identity token out of errors", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad token secret-jwt"}`))
		}))
		defer server.Close()

		_, _, err := Exchange(context.Background(), server.Client(), server.URL, "secret-jwt", "terraform")
		if err == nil || strings.Contains(err.Error(), "secret-jwt") || !strings.Contains(err.Error(), "invalid_grant") {
			t.Errorf("got %v, want invalid_grant without the token", err)
		}
	})

	t.Run("keeps a token cut at the message limit out of errors", func(t *testing.T) {
		// The access token starts just before the 300-byte limit, so cutting first would keep its prefix.
		access := "SECRETACCESSTOKEN" + strings.Repeat("x", 40)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "invalid_request", "error_description": strings.Repeat("d", 274) + access, "access_token": access,
			})
		}))
		defer server.Close()

		_, _, err := Exchange(context.Background(), server.Client(), server.URL, "jwt", "terraform")
		if err == nil || strings.Contains(err.Error(), "SECRETACCE") {
			t.Errorf("got %v, want an error without any part of the token", err)
		}
	})

	t.Run("refuses a response without a token", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{}`))
		}))
		defer server.Close()

		if _, _, err := Exchange(context.Background(), server.Client(), server.URL, "jwt", "terraform"); err == nil {
			t.Error("got no error")
		}
	})
}

func TestCachingTokenSource(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var mints atomic.Int32
	tokens := cachingTokenSource(func(context.Context) (string, time.Duration, error) {
		n := mints.Add(1)
		return "token-" + string(rune('0'+n)), 10 * time.Minute, nil
	}, clock)

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if got, err := tokens(context.Background()); err != nil || got != "token-1" {
				t.Errorf("got %q, %v; want token-1", got, err)
			}
		})
	}
	wg.Wait()
	if mints.Load() != 1 {
		t.Fatalf("minted %d tokens for parallel callers, want 1", mints.Load())
	}

	now = now.Add(8 * time.Minute)
	if got, _ := tokens(context.Background()); got != "token-1" {
		t.Errorf("got %q before the refresh margin, want token-1", got)
	}
	now = now.Add(2 * time.Minute)
	if got, _ := tokens(context.Background()); got != "token-2" {
		t.Errorf("got %q within a minute of expiry, want token-2", got)
	}
}

func TestCachingTokenSourceDoesNotCacheErrors(t *testing.T) {
	fail := true
	tokens := cachingTokenSource(func(context.Context) (string, time.Duration, error) {
		if fail {
			return "", 0, errors.New("denied")
		}
		return "token", 0, nil
	}, time.Now)
	if _, err := tokens(context.Background()); err == nil {
		t.Fatal("got no error")
	}
	fail = false
	if got, err := tokens(context.Background()); err != nil || got != "token" {
		t.Errorf("got %q, %v; want token", got, err)
	}
}

func TestWebIdentityToken(t *testing.T) {
	var in *sts.GetWebIdentityTokenInput
	get := func(_ context.Context, i *sts.GetWebIdentityTokenInput, _ ...func(*sts.Options)) (*sts.GetWebIdentityTokenOutput, error) {
		in = i
		return &sts.GetWebIdentityTokenOutput{WebIdentityToken: aws.String("jwt")}, nil
	}
	jwt, err := webIdentityToken(context.Background(), get, AWSWebIdentity{Audience: "control-plane"})
	if err != nil || jwt != "jwt" {
		t.Fatalf("got %q, %v", jwt, err)
	}
	if len(in.Audience) != 1 || in.Audience[0] != "control-plane" || aws.ToString(in.SigningAlgorithm) != "RS256" || aws.ToInt32(in.DurationSeconds) != DefaultDurationSeconds {
		t.Errorf("unexpected request: %+v", in)
	}
}

const assumeRoleResponse = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>ASIAEXAMPLE</AccessKeyId>
      <SecretAccessKey>secret</SecretAccessKey>
      <SessionToken>session</SessionToken>
      <Expiration>2099-01-01T00:00:00Z</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::111111111111:assumed-role/target/session</Arn>
      <AssumedRoleId>AROAEXAMPLE:session</AssumedRoleId>
    </AssumedRoleUser>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>request</RequestId></ResponseMetadata>
</AssumeRoleResponse>`

// A profile that assumes a role usually names no region, and the SDK builds that role's STS client
// while the configuration loads. Every AssumeRole in the chain must still get a region.
func TestLoadAWSConfigRegion(t *testing.T) {
	const chain = "[profile chain]\nrole_arn = arn:aws:iam::111111111111:role/target\nsource_profile = base\n"
	const base = "\n[profile base]\naws_access_key_id = AKIDEXAMPLE\naws_secret_access_key = secret\n"
	for _, tc := range []struct {
		name, config, region, want string
	}{
		{name: "a role chain with no region gets the default", config: chain + base, want: DefaultRegion},
		{name: "the profile's region wins over the default", config: chain + "region = eu-west-1\n" + base, want: "eu-west-1"},
		{name: "the provider's region wins over the profile's", config: chain + "region = eu-west-1\n" + base, region: "us-west-2", want: "us-west-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil || r.Form.Get("Action") != "AssumeRole" {
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				// Credential=<key>/<date>/<region>/sts/aws4_request
				_, scope, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
				region := ""
				if parts := strings.Split(scope, "/"); len(parts) > 2 {
					region = parts[2]
				}
				mu.Lock()
				calls = append(calls, r.Form.Get("RoleArn")+" in "+region)
				mu.Unlock()
				w.Header().Set("Content-Type", "text/xml")
				_, _ = io.WriteString(w, assumeRoleResponse)
			}))
			defer server.Close()

			dir := t.TempDir()
			configFile, empty := filepath.Join(dir, "config"), filepath.Join(dir, "empty")
			for path, content := range map[string]string{configFile: tc.config, empty: ""} {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for key, value := range map[string]string{
				"AWS_ENDPOINT_URL_STS": server.URL, "AWS_CONFIG_FILE": empty, "AWS_SHARED_CREDENTIALS_FILE": empty,
				"AWS_REGION": "", "AWS_DEFAULT_REGION": "", "AWS_PROFILE": "", "AWS_ACCESS_KEY_ID": "",
				"AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "", "AWS_ROLE_ARN": "", "AWS_WEB_IDENTITY_TOKEN_FILE": "",
			} {
				t.Setenv(key, value)
			}

			cfg, err := loadAWSConfig(context.Background(), AWSWebIdentity{
				Profile: "chain", SharedConfigFiles: []string{configFile}, Region: tc.region,
				RoleARN: "arn:aws:iam::222222222222:role/provisioner",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cfg.Credentials.Retrieve(context.Background()); err != nil {
				t.Fatalf("retrieve credentials: %v", err)
			}
			want := []string{"arn:aws:iam::111111111111:role/target in " + tc.want, "arn:aws:iam::222222222222:role/provisioner in " + tc.want}
			if cfg.Region != tc.want || strings.Join(calls, ", ") != strings.Join(want, ", ") {
				t.Errorf("region %q, AssumeRole calls %q; want %q and %q", cfg.Region, calls, tc.want, want)
			}
		})
	}
}
