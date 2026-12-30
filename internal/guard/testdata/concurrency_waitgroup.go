// This file is a fixture, never compiled and never part of the build. It starts
// one goroutine with a go statement and one through WaitGroup.Go, so the guard
// can be proved to count both.
package probe

import "sync"

func both(done chan struct{}) {
	var all sync.WaitGroup
	all.Go(func() { <-done })
	go all.Wait()
}
