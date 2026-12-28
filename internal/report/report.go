package report

import (
	"fmt"
)

type Report struct{ Failed, Warned int }

func (r *Report) Ok(f string, a ...any)   { fmt.Printf("  ok    "+f+"\n", a...) }
func (r *Report) Bad(f string, a ...any)  { fmt.Printf("  FAIL  "+f+"\n", a...); r.Failed++ }
func (r *Report) Warn(f string, a ...any) { fmt.Printf("  warn  "+f+"\n", a...); r.Warned++ }
func (r *Report) Info(f string, a ...any) { fmt.Printf("  -     "+f+"\n", a...) }
