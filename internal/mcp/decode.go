package mcp

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/donislawdev/certdoctor/internal/tool/spec"
)

// The tools of "certdoctor tool", which read what they are given and connect
// nowhere (ADR141). Each runs as the command line does it, in a process of its
// own, through the request document the window uses, so a token never stands in
// an argument and a certificate that breaks a parser ends that process.

// longestDecoded is the longest description of what was decoded that is handed
// on whole. A chain of four certificates takes about a third of it.
const longestDecoded = 32 << 10

// source is one input of a tool as the request document gives it.
type source struct {
	// An empty text is given as one: a NO_PROXY nobody set is a question too.
	Text *string `json:"text,omitzero"`
	Path string  `json:"path,omitempty"`
}

// Decoded is what a tool says of its input.
type Decoded struct {
	Checks []Check `json:"checks"`
	// Data is the tool's own description of what it read.
	Data  jsontext.Value `json:"data,omitempty"`
	Notes []string       `json:"notes,omitempty"`
}

// Check is one thing a tool checked.
type Check struct {
	Check  string `json:"check"`
	Status string `json:"status"`
	Says   string `json:"says"`
}

// decode runs one tool on its inputs.
func (c *call) decode(ctx context.Context, tool string, inputs map[string]source) (any, error) {
	request, err := json.Marshal(struct {
		Schema string            `json:"schema_version"`
		Tool   string            `json:"tool"`
		Inputs map[string]source `json:"inputs"`
	}{spec.SchemaVersion, tool, inputs})
	if err != nil {
		return nil, errors.New("the input is not text this program can pass on")
	}
	written, err := c.quick(ctx, []string{"tool", tool, "--request=-", "--json"}, request)
	if err != nil {
		return nil, err
	}
	d, err := spec.ReadDocument(written)
	if err != nil {
		return nil, errors.New("what the tool wrote is not a document this server can read")
	}
	out := Decoded{Data: jsontext.Value(d.Data), Notes: short(d.Notes)}
	for _, check := range d.Checks {
		out.Checks = append(out.Checks, Check{Check: check.ID, Status: check.Status, Says: cut(check.Summary)})
	}
	if len(d.Data) > longestDecoded {
		out.Data = nil
		out.Notes = append(out.Notes, fmt.Sprintf("The description is %d kB long and is left out, so these are the checks alone. Give fewer certificates at once to read all of it.", len(d.Data)>>10))
	}
	return out, nil
}

// given is an input that comes as text or as a file of the person's folder.
type given struct {
	File string `json:"file" says:"Instead of text: the name of a file in the folder the person opened to assistants."`
}

// source is the one of the two that was given.
func (g given) source(c *call, text string) (source, error) {
	switch {
	case (text == "") == (g.File == ""):
		return source{}, errors.New("give the input as text or as file, exactly one of the two")
	case text != "":
		return source{Text: &text}, nil
	}
	if refused := (need{folder: true}).missing(c.allowed, nil); refused != "" {
		return source{}, errors.New(refused)
	}
	path, err := c.inTheFolder(g.File)
	return source{Path: path}, err
}

type certInput struct {
	Text string `json:"text" says:"The certificate or the whole chain as text: PEM with its BEGIN and END lines, or base64."`
	given
}

func decodeCertificate(ctx context.Context, c *call, in certInput) (any, error) {
	return c.decodeOne(ctx, "cert", in.given, in.Text)
}

type csrInput struct {
	Text string `json:"text" says:"The certificate signing request as text: PEM with its BEGIN and END lines, or base64."`
	given
}

func decodeCSR(ctx context.Context, c *call, in csrInput) (any, error) {
	return c.decodeOne(ctx, "csr", in.given, in.Text)
}

type jwtInput struct {
	Text string `json:"text" says:"The token: three parts with dots between them, with or without Bearer in front."`
	given
}

func decodeJWT(ctx context.Context, c *call, in jwtInput) (any, error) {
	return c.decodeOne(ctx, "jwt", in.given, in.Text)
}

// decodeOne runs a tool that takes one input.
func (c *call) decodeOne(ctx context.Context, tool string, g given, text string) (any, error) {
	from, err := g.source(c, text)
	if err != nil {
		return nil, err
	}
	t, _ := spec.Find(tool)
	return c.decode(ctx, tool, map[string]source{t.Inputs[0].Name: from})
}

type noProxyInput struct {
	List    string `json:"list" says:"The value of NO_PROXY, such as localhost,.example.com,10.0.0.0/8. Left out, it is as if the variable were not set."`
	Address string `json:"address" need:"" says:"The address to ask about: a whole one such as https://api.example.com:8443, or a host with or without a port."`
}

func checkNoProxy(ctx context.Context, c *call, in noProxyInput) (any, error) {
	return c.decode(ctx, "noproxy", map[string]source{"list": {Text: &in.List}, "address": {Text: &in.Address}})
}
