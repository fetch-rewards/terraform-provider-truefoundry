package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const (
	// DefaultDurationSeconds is the lifetime asked of AWS for a web identity token.
	DefaultDurationSeconds = 300
	// DefaultRegion is the region of the STS endpoint when neither the provider nor the AWS
	// configuration names one.
	DefaultRegion = "us-east-1"
	// defaultTokenLifetime applies when the token exchange does not say how long its token lasts.
	defaultTokenLifetime = 10 * time.Minute
	// refreshMargin is how long before expiry a token is replaced.
	refreshMargin = time.Minute
)

// AWSWebIdentity gets control plane tokens without a stored secret. AWS signs a web identity token
// for an IAM role, and the control plane exchanges it for a token of a virtual account whose
// identity provider mapping accepts that role.
type AWSWebIdentity struct {
	// Host is the control plane URL, as NormalizeHost returns it. The token exchange endpoint is
	// found from it: the control plane names its tenant, whose issuer names the endpoint.
	Host string
	// Audience is the audience of the AWS web identity token.
	Audience string
	// VirtualAccount is the virtual account the token is exchanged for.
	VirtualAccount string
	// RoleARN, when set, is assumed before the web identity token is requested.
	RoleARN string
	// SessionName names the assumed role session.
	SessionName string
	// Profile and SharedConfigFiles select the base AWS credentials.
	Profile           string
	SharedConfigFiles []string
	// Region is the region of the STS endpoint.
	Region string
	// DurationSeconds is the lifetime asked of AWS for the web identity token.
	DurationSeconds int32
}

// NewAWSWebIdentityTokenSource returns tokens obtained with settings, reusing each until shortly
// before it expires. No AWS or control plane call is made until the first token is needed.
func NewAWSWebIdentityTokenSource(ctx context.Context, settings AWSWebIdentity, httpClient *http.Client) (TokenSource, error) {
	cfg, err := loadAWSConfig(ctx, settings)
	if err != nil {
		return nil, err
	}
	stsClient := sts.NewFromConfig(cfg)
	return cachingTokenSource(awsWebIdentityMint(settings, httpClient, stsClient.GetWebIdentityToken), time.Now), nil
}

// loadAWSConfig loads the AWS configuration settings names, assuming settings.RoleARN when it is set.
func loadAWSConfig(ctx context.Context, settings AWSWebIdentity) (aws.Config, error) {
	var opts []func(*config.LoadOptions) error
	if settings.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(settings.Profile))
	}
	if len(settings.SharedConfigFiles) > 0 {
		opts = append(opts, config.WithSharedConfigFiles(settings.SharedConfigFiles))
	}
	if settings.Region != "" {
		opts = append(opts, config.WithRegion(settings.Region))
	}
	// A profile that assumes a role gets its STS clients while the configuration loads, so the
	// default region must apply during loading; setting it on the loaded configuration is too late.
	opts = append(opts, config.WithDefaultRegion(DefaultRegion))
	// STS refuses a web identity token that would outlive the calling session
	// (SessionDurationEscalation), so cached credentials are renewed while more than a token's
	// lifetime remains.
	window := time.Duration(tokenDuration(settings))*time.Second + refreshMargin
	opts = append(opts, config.WithCredentialsCacheOptions(func(o *aws.CredentialsCacheOptions) { o.ExpiryWindow = window }))
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("load the AWS configuration: %w", err)
	}
	if settings.RoleARN != "" {
		assume := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), settings.RoleARN, func(o *stscreds.AssumeRoleOptions) {
			if settings.SessionName != "" {
				o.RoleSessionName = settings.SessionName
			}
			// The session must outlast the renewal window, or every token request would renew it.
			if session := window + time.Minute; session > stscreds.DefaultDuration {
				o.Duration = session
			}
		})
		cfg.Credentials = aws.NewCredentialsCache(assume, func(o *aws.CredentialsCacheOptions) { o.ExpiryWindow = window })
	}
	return cfg, nil
}

type mintFunc func(ctx context.Context) (token string, lifetime time.Duration, err error)

// awsWebIdentityMint finds the token endpoint on its first call, before asking AWS for a web
// identity token, so a misconfigured host never gets one. Calls must not overlap, which
// cachingTokenSource ensures.
func awsWebIdentityMint(settings AWSWebIdentity, httpClient *http.Client, get getWebIdentityToken) mintFunc {
	var tokenURL string
	return func(ctx context.Context) (string, time.Duration, error) {
		if tokenURL == "" {
			tenant, err := LookupTenant(ctx, httpClient, settings.Host)
			if err != nil {
				return "", 0, err
			}
			discovered, err := DiscoverTokenEndpoint(ctx, httpClient, issuerOf(settings.Host, tenant))
			if err != nil {
				return "", 0, err
			}
			tokenURL = discovered
		}
		// A retry asks AWS for a fresh web identity token rather than resending one the control plane
		// may already have accepted.
		var token string
		var lifetime time.Duration
		err := withRetries(ctx, func() error {
			jwt, err := webIdentityToken(ctx, get, settings)
			if err != nil {
				return err
			}
			token, lifetime, err = Exchange(ctx, httpClient, tokenURL, jwt, settings.VirtualAccount)
			return err
		})
		return token, lifetime, err
	}
}

// tokenDuration is the lifetime asked of AWS for a web identity token, in seconds.
func tokenDuration(settings AWSWebIdentity) int32 {
	if settings.DurationSeconds == 0 {
		return DefaultDurationSeconds
	}
	return settings.DurationSeconds
}

// cachingTokenSource serializes minting, so resources that Terraform runs in parallel share a token.
func cachingTokenSource(mint mintFunc, now func() time.Time) TokenSource {
	var mu sync.Mutex
	var token string
	var replaceAt time.Time
	return func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if token != "" && now().Before(replaceAt) {
			return token, nil
		}
		minted, lifetime, err := mint(ctx)
		if err != nil {
			return "", err
		}
		if lifetime <= 0 {
			lifetime = defaultTokenLifetime
		}
		reuse := lifetime - refreshMargin
		if reuse < lifetime/2 {
			reuse = lifetime / 2
		}
		token, replaceAt = minted, now().Add(reuse)
		return token, nil
	}
}

type getWebIdentityToken func(ctx context.Context, in *sts.GetWebIdentityTokenInput, opts ...func(*sts.Options)) (*sts.GetWebIdentityTokenOutput, error)

func webIdentityToken(ctx context.Context, get getWebIdentityToken, settings AWSWebIdentity) (string, error) {
	out, err := get(ctx, &sts.GetWebIdentityTokenInput{
		Audience:         []string{settings.Audience},
		SigningAlgorithm: aws.String("RS256"),
		DurationSeconds:  aws.Int32(tokenDuration(settings)),
	})
	if err != nil {
		return "", fmt.Errorf("get an AWS web identity token: %w", err)
	}
	jwt := aws.ToString(out.WebIdentityToken)
	if jwt == "" {
		return "", errors.New("AWS returned an empty web identity token")
	}
	return jwt, nil
}

// Exchange trades a web identity token for a control plane token of virtualAccount and reports how
// long the token lasts, or zero when the response does not say. The request carries the web
// identity token, so redirects are never followed and errors never include it.
func Exchange(ctx context.Context, httpClient *http.Client, tokenURL, webIdentityToken, virtualAccount string) (string, time.Duration, error) {
	body, err := json.Marshal(map[string]string{
		"grant_type":         tokenExchangeGrant,
		"subject_token":      webIdentityToken,
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
		"tfy_subject":        "virtual_account:" + virtualAccount,
	})
	if err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(body))
	if err != nil {
		return "", 0, fmt.Errorf("token exchange for %s: %w", virtualAccount, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := withoutRedirects(httpClient).Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("token exchange for %s: %w", virtualAccount, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", 0, fmt.Errorf("read the token exchange for %s: %w", virtualAccount, err)
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	decodeErr := json.Unmarshal(raw, &parsed)
	if resp.StatusCode != http.StatusOK {
		message := strings.TrimSpace(parsed.Error + " " + parsed.Description)
		if message == "" {
			message = string(raw)
		}
		message = redact(message, webIdentityToken, parsed.AccessToken)
		return "", 0, &httpError{status: resp.StatusCode,
			msg: fmt.Sprintf("token exchange for %s returned HTTP %d: %s", virtualAccount, resp.StatusCode, message)}
	}
	if decodeErr != nil {
		return "", 0, fmt.Errorf("token exchange for %s returned unreadable JSON: %w", virtualAccount, decodeErr)
	}
	if parsed.AccessToken == "" {
		return "", 0, fmt.Errorf("token exchange for %s returned no token", virtualAccount)
	}
	return parsed.AccessToken, time.Duration(parsed.ExpiresIn) * time.Second, nil
}
