package render

import (
	"fmt"
	"time"

	"github.com/donislawdev/certdoctor/internal/core/report"
)

func environmentVariableFrom(j *jsonEnvironmentVariable) *report.EnvironmentVariable {
	if j == nil {
		return nil
	}
	return &report.EnvironmentVariable{
		Name: j.Name, Value: orEmpty(j.Value), Set: j.Set, CarriedCredentials: j.CarriedCredentials,
	}
}

func nameResolutionFrom(j *jsonNameResolution) *report.NameResolution {
	if j == nil {
		return nil
	}
	return &report.NameResolution{
		Name:         j.Name,
		View:         report.ResolutionView(j.View),
		Resolver:     orEmpty(j.Resolver),
		QueryType:    orEmpty(j.QueryType),
		ResponseCode: orEmpty(j.ResponseCode),
		NoAnswer:     report.NoAnswer(orEmpty(j.NoAnswer)),
		Addresses:    copied(j.Addresses),
		DurationMS:   j.DurationMS,
		Divergence:   report.Divergence(orEmpty(j.Divergence)),
	}
}

func tcpConnectFrom(j *jsonTCPConnect) *report.TCPConnect {
	if j == nil {
		return nil
	}
	return &report.TCPConnect{
		Address: j.Address, Port: j.Port, Outcome: report.ConnectOutcome(j.Outcome), DurationMS: j.DurationMS,
	}
}

// tlsHandshakeFrom is the one body with values a cast cannot carry: the
// validity of each certificate is a time.
func tlsHandshakeFrom(where string, j *jsonTLSHandshake) (*report.TLSHandshake, []error) {
	if j == nil {
		return nil, nil
	}
	shake := &report.TLSHandshake{
		Address:                    j.Address,
		Port:                       j.Port,
		Completed:                  j.Completed,
		NotCompleted:               orEmpty(j.NotCompleted),
		Version:                    orEmpty(j.Version),
		CipherSuiteName:            orEmpty(j.CipherSuiteName),
		ALPN:                       orEmpty(j.ALPN),
		ServerName:                 orEmpty(j.ServerName),
		ClientCertificateRequested: j.ClientCertificateRequested != nil && *j.ClientCertificateRequested,
		LeafFingerprintSHA256:      orEmpty(j.LeafFingerprintSHA256),
		ChainComplete:              j.ChainComplete != nil && *j.ChainComplete,
		MatchesFirstAddress:        flag(j.MatchesFirstAddress),
		NameCovered:                flag(j.NameCovered),
	}
	if j.CipherSuite != nil {
		shake.CipherSuite = *j.CipherSuite
	}
	if j.Chain == nil {
		return shake, nil
	}
	var problems []error
	shake.Chain = make([]report.Certificate, 0, len(j.Chain))
	for i, c := range j.Chain {
		at := fmt.Sprintf("%s.tls_handshake.chain[%d]", where, i)
		notBefore, err := time.Parse(time.RFC3339, c.NotBefore)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s.not_before is not a time: %q", at, c.NotBefore))
		}
		notAfter, err := time.Parse(time.RFC3339, c.NotAfter)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s.not_after is not a time: %q", at, c.NotAfter))
		}
		shake.Chain = append(shake.Chain, report.Certificate{
			Subject:           c.Subject,
			Issuer:            c.Issuer,
			DNSNames:          copied(c.DNSNames),
			NotBefore:         notBefore,
			NotAfter:          notAfter,
			FingerprintSHA256: c.FingerprintSHA256,
			IsCA:              c.IsCA,
		})
	}
	return shake, problems
}

func proxyStackFrom(j *jsonProxyStack) *report.ProxyStack {
	if j == nil {
		return nil
	}
	stack := &report.ProxyStack{
		Stack:      j.Stack,
		Read:       j.Read,
		Detail:     orEmpty(j.Detail),
		Bypass:     j.Bypass,
		BypassSet:  j.BypassSet,
		PACURL:     j.PACURL,
		AutoDetect: tristateOf(j.AutoDetect),
		Caveats:    copied(j.Caveats),
	}
	// NIL STAYS NIL, for the servers and the exception list alike: a place that
	// was not read and a place read and found empty are the two answers this
	// body exists to keep apart, and the document carries the difference as a
	// null against an empty array.
	if j.Servers != nil {
		stack.Servers = make([]report.ProxyServer, 0, len(j.Servers))
		for _, server := range j.Servers {
			stack.Servers = append(stack.Servers, proxyServerFrom(server))
		}
	}
	if j.Selected != nil {
		selected := proxyServerFrom(*j.Selected)
		stack.Selected = &selected
	}
	if j.BypassRules != nil {
		stack.BypassRules = make([]report.ProxyBypassRule, 0, len(j.BypassRules))
		for _, rule := range j.BypassRules {
			stack.BypassRules = append(stack.BypassRules, report.ProxyBypassRule{Rule: rule.Rule, Bypasses: rule.Bypasses})
		}
	}
	return stack
}

func proxyServerFrom(j jsonProxyServer) report.ProxyServer {
	return report.ProxyServer{
		Protocol: j.Protocol, Scheme: j.Scheme, Address: j.Address, CarriedCredentials: j.CarriedCredentials,
	}
}

func stackDivergenceFrom(j *jsonStackDivergence) *report.StackDivergence {
	if j == nil {
		return nil
	}
	return &report.StackDivergence{Class: j.Class, Stacks: copied(j.Stacks)}
}

func pacScriptFrom(j *jsonPACScript) *report.PACScript {
	if j == nil {
		return nil
	}
	script := &report.PACScript{
		URL:     j.URL,
		NamedBy: copied(j.NamedBy),
		Fetched: j.Fetched,
		Detail:  orEmpty(j.Detail),
		Outcome: j.Outcome,
		Answer:  j.Answer,
		Caveats: copied(j.Caveats),
	}
	// Nil stays nil for the directives and the names asked, for the reason
	// proxyStackFrom gives: nothing evaluated is a different answer from an
	// evaluation that named nothing.
	if j.Directives != nil {
		script.Directives = make([]report.PACDirective, 0, len(j.Directives))
		for _, directive := range j.Directives {
			script.Directives = append(script.Directives, pacDirectiveFrom(directive))
		}
	}
	if j.Selected != nil {
		selected := pacDirectiveFrom(*j.Selected)
		script.Selected = &selected
	}
	if j.Asked != nil {
		script.Asked = copied(j.Asked)
	}
	return script
}

func pacDirectiveFrom(j jsonPACDirective) report.PACDirective {
	return report.PACDirective{Kind: j.Kind, Endpoint: j.Endpoint, Recognised: j.Recognised}
}

func proxyChallengeFrom(j *jsonProxyChallenge) *report.ProxyChallenge {
	if j == nil {
		return nil
	}
	challenge := &report.ProxyChallenge{
		Endpoint:           j.Endpoint,
		NamedBy:            copied(j.NamedBy),
		Asked:              j.Asked,
		Detail:             orEmpty(j.Detail),
		Query:              j.Query,
		Status:             j.Status,
		CarriedCredentials: j.CarriedCredentials,
		Caveats:            copied(j.Caveats),
		Schemes:            make([]report.ProxyAuthScheme, 0, len(j.Schemes)),
	}
	for _, scheme := range j.Schemes {
		challenge.Schemes = append(challenge.Schemes, report.ProxyAuthScheme{Scheme: scheme.Scheme, Realm: scheme.Realm})
	}
	return challenge
}
