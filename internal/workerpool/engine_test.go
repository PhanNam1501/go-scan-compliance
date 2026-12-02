package workerpool

import (
	"context"
	"sync"
	"testing"
	"time"
)

type sleepHandler struct {
	delay time.Duration
	mu    sync.Mutex
	seen  map[int]int
}

func (h *sleepHandler) Handle(ctx context.Context, job int) (int, error) {
	time.Sleep(h.delay)
	h.mu.Lock()
	h.seen[job] = WorkerID(ctx)
	h.mu.Unlock()
	return job * 2, nil
}

func TestEngineScalesWorkersWhileRunning(t *testing.T) {
	handler := &sleepHandler{delay: 50 * time.Millisecond, seen: map[int]int{}}
	engine := NewEngine(context.Background(), 1, handler)
	ctrl := engine.Controller()

	if ctrl.NumWorkers() != 1 {
		t.Fatalf("NumWorkers = %d, want 1", ctrl.NumWorkers())
	}

	results := make([]Result[int, int], 0, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for r := range engine.Results() {
			results = append(results, r)
		}
	}()

	ctrl.AppendWorker(2)
	if ctrl.NumWorkers() != 3 {
		t.Fatalf("NumWorkers after append = %d, want 3", ctrl.NumWorkers())
	}

	ctrl.RemoveWorkers(1)
	if ctrl.NumWorkers() != 2 {
		t.Fatalf("NumWorkers after remove = %d, want 2", ctrl.NumWorkers())
	}

	for i := 0; i < 4; i++ {
		if !engine.Consume(i) {
			t.Fatalf("Consume(%d) returned false", i)
		}
	}
	engine.Close()
	<-done

	if len(results) != 4 {
		t.Fatalf("got %d results, want 4", len(results))
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatalf("job %d errored: %v", r.Job, r.Err)
		}
		if r.Value != r.Job*2 {
			t.Fatalf("job %d value = %d, want %d", r.Job, r.Value, r.Job*2)
		}
	}
}

func TestRunStillWorksAsWrapper(t *testing.T) {
	handler := &sleepHandler{delay: time.Millisecond, seen: map[int]int{}}
	results := Run(context.Background(), 2, []int{1, 2, 3}, handler)
	if len(results) != 3 {
		t.Fatalf("got %d results, want 3", len(results))
	}
}
