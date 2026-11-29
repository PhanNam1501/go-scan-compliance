package workerpool

import "context"

// Run spreads jobs across numWorkers agents and returns every result.
func Run[J, R any](ctx context.Context, numWorkers int, jobs []J, handler Handler[J, R]) []Result[J, R] {
	pool := NewPool(ctx, numWorkers, handler)

	results := make([]Result[J, R], 0, len(jobs))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for r := range pool.Results() {
			results = append(results, r)
		}
	}()

	for _, job := range jobs {
		if !pool.Consume(job) {
			break
		}
	}
	pool.Close()
	<-done
	return results
}
