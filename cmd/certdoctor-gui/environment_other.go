//go:build !windows

package main

// accountVariables is nothing outside Windows. No other system keeps variables
// for an account in one place a new program is given them from: a shell reads
// its own files, and an export command reaches only what that shell starts.
func accountVariables() (variables, error) { return nil, nil }
