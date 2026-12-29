# The Go this project is built with, in the one form Dependabot can propose the
# next version of. Its gomod ecosystem moves modules and leaves the go line of a
# go.mod alone.
#
# Nothing builds this file and no job runs this image. What decides is the go
# line of go.mod, which actions/setup-go reads, and a guard holds this tag to it
# (TestOneGoVersionEverywhere). So a pull request that moves the tag is red until
# go.mod, tools/probe-macos-truststore/go.mod and .github/go-tools/go.mod say the
# same version in it, and that is the moment to read what the release changes in
# crypto/tls and crypto/x509, which this program stands on.
#
# golang is the image Docker builds from the archives Go publishes
# (https://hub.docker.com/_/golang, read 2026-12-29). The digest is the
# multi-platform index, read from Docker Hub that day.
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a
