package genfix

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"go-scan-compliance/internal/workerpool"
)

// parseWorkersCommand parses interactive scaling commands:
//
//	workers       query the current number of agents
//	workers +N    add N agents
//	workers -N    remove N agents (they stop after their current job)
//
// It returns ok=false for anything that is not a workers command.
func parseWorkersCommand(line string) (delta int, query, ok bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 || fields[0] != "workers" {
		return 0, false, false
	}
	if len(fields) == 1 {
		return 0, true, true
	}
	if len(fields) != 2 {
		return 0, false, false
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n == 0 {
		return 0, false, false
	}
	return n, false, true
}

// watchWorkerCommands reads scaling commands from r until EOF and applies them
// to the pool controller. It is meant to run in a goroutine while generation
// is in flight.
func watchWorkerCommands(r io.Reader, ctrl workerpool.Controller) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		delta, query, ok := parseWorkersCommand(line)
		switch {
		case !ok:
			if strings.HasPrefix(line, "workers") {
				fmt.Println(`usage: workers [+N|-N]`)
			}
		case query:
			fmt.Printf("%d agents in the pool\n", ctrl.NumWorkers())
		case delta > 0:
			ctrl.AppendWorker(delta)
			fmt.Printf("added %d agents, now %d\n", delta, ctrl.NumWorkers())
		default:
			ctrl.RemoveWorkers(-delta)
			fmt.Printf("removing %d agents after their current job, now %d\n", -delta, ctrl.NumWorkers())
		}
	}
}
