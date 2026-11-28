package workerpool

import (
	"context"
	"log"
	"sync"
	"time"

	resizablechannel "github.com/IndieFluid/fluid-core-sdk/resizablechannel"
)

// Handler processes one job. Every worker (agent) of a pool shares the same handler.
type Handler[J, R any] interface {
	Handle(ctx context.Context, job J) (R, error)
}

type Result[J, R any] struct {
	WorkerID int
	Job      J
	Value    R
	Err      error
	Duration time.Duration
}

const restartDelay = 1 * time.Second

type workerIDKey struct{}

func withWorkerID(ctx context.Context, id int) context.Context {
	return context.WithValue(ctx, workerIDKey{}, id)
}

// WorkerID returns the id of the agent handling the job, or 0 outside a worker.
func WorkerID(ctx context.Context) int {
	id, _ := ctx.Value(workerIDKey{}).(int)
	return id
}

type Pool[J, R any] struct {
	handler     Handler[J, R]
	numWorkers  int
	nextID      int
	messageChan *resizablechannel.ResizableChannel[J]
	removeChan  *resizablechannel.ResizableChannel[struct{}]
	resultChan  chan Result[J, R]
	wg          *sync.WaitGroup
	mu          *sync.Mutex
	ctx         context.Context
	cancel      context.CancelFunc
}

func NewPool[J, R any](parent context.Context, numWorkers int, handler Handler[J, R]) *Pool[J, R] {
	if numWorkers < 1 {
		numWorkers = 1
	}
	ctx, cancel := context.WithCancel(parent)
	p := &Pool[J, R]{
		handler:     handler,
		numWorkers:  numWorkers,
		messageChan: resizablechannel.NewResizableChannel[J](numWorkers),
		removeChan:  resizablechannel.NewResizableChannel[struct{}](numWorkers),
		resultChan:  make(chan Result[J, R], numWorkers),
		wg:          &sync.WaitGroup{},
		mu:          &sync.Mutex{},
		ctx:         ctx,
		cancel:      cancel,
	}

	p.mu.Lock()
	for i := 0; i < numWorkers; i++ {
		p.startWorkerLocked()
	}
	p.mu.Unlock()

	log.Printf("starting worker pool with %d agents", numWorkers)
	return p
}

// Consume queues a job; it returns false if the pool context is cancelled.
func (p *Pool[J, R]) Consume(job J) bool {
	select {
	case p.messageChan.Input() <- &job:
		return true
	case <-p.ctx.Done():
		return false
	}
}

func (p *Pool[J, R]) Results() <-chan Result[J, R] {
	return p.resultChan
}

func (p *Pool[J, R]) NumWorkers() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.numWorkers
}

func (p *Pool[J, R]) AppendWorker(n int) {
	p.changeWorkerCount(n)
}

// RemoveWorkers stops n agents once they finish their current job.
func (p *Pool[J, R]) RemoveWorkers(n int) {
	p.changeWorkerCount(-n)
}

func (p *Pool[J, R]) changeWorkerCount(delta int) {
	p.mu.Lock()
	target := p.numWorkers + delta
	if target < 0 {
		target = 0
	}
	diff := target - p.numWorkers
	if diff == 0 {
		p.mu.Unlock()
		return
	}
	p.numWorkers = target

	// Channel buffers follow the number of agents; a resizable channel cannot go below 1.
	size := max(target, 1)
	p.messageChan.Resize(size)
	p.removeChan.Resize(size)

	if diff > 0 {
		for i := 0; i < diff; i++ {
			p.startWorkerLocked()
		}
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()

	for i := 0; i < -diff; i++ {
		go func() {
			select {
			case p.removeChan.Input() <- &struct{}{}:
			case <-p.ctx.Done():
			}
		}()
	}
}

// Close stops accepting jobs, waits for queued jobs to finish, then closes Results.
func (p *Pool[J, R]) Close() {
	p.messageChan.Close()
	p.wg.Wait()
	p.cancel()
	p.removeChan.Close()
	close(p.resultChan)
}

func (p *Pool[J, R]) startWorkerLocked() {
	p.nextID++
	w := &worker[J, R]{id: p.nextID, pool: p}
	p.wg.Add(1)
	go w.work()
}

func (p *Pool[J, R]) restartWorker() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.startWorkerLocked()
}

func (p *Pool[J, R]) emit(r Result[J, R]) {
	select {
	case p.resultChan <- r:
	case <-p.ctx.Done():
	}
}
