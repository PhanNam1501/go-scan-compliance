package workerpool

import "context"

// Controller is the runtime control surface of a pool: scaling workers up or
// down while jobs are in flight. *Pool implements it.
type Controller interface {
	// AppendWorker starts n additional workers.
	AppendWorker(n int)
	// RemoveWorkers stops n workers once they finish their current job.
	RemoveWorkers(n int)
	// NumWorkers reports the current number of workers.
	NumWorkers() int
}

// Engine owns a Pool for the lifetime of one batch of jobs and exposes its
// control surface so callers can scale workers while the batch is running.
type Engine[J, R any] struct {
	pool *Pool[J, R]
}

func NewEngine[J, R any](ctx context.Context, numWorkers int, handler Handler[J, R]) *Engine[J, R] {
	return &Engine[J, R]{pool: NewPool(ctx, numWorkers, handler)}
}

// Controller returns the pool's runtime control surface.
func (e *Engine[J, R]) Controller() Controller {
	return e.pool
}

// Consume queues a job; it returns false if the pool context is cancelled.
func (e *Engine[J, R]) Consume(job J) bool {
	return e.pool.Consume(job)
}

func (e *Engine[J, R]) Results() <-chan Result[J, R] {
	return e.pool.Results()
}

// Close stops accepting jobs, waits for queued jobs to finish, then closes Results.
func (e *Engine[J, R]) Close() {
	e.pool.Close()
}

// Run spreads jobs across numWorkers agents and returns every result.
func Run[J, R any](ctx context.Context, numWorkers int, jobs []J, handler Handler[J, R]) []Result[J, R] {
	engine := NewEngine(ctx, numWorkers, handler)

	results := make([]Result[J, R], 0, len(jobs))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for r := range engine.Results() {
			results = append(results, r)
		}
	}()

	for _, job := range jobs {
		if !engine.Consume(job) {
			break
		}
	}
	engine.Close()
	<-done
	return results
}
