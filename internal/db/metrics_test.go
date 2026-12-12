package db

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func TestMetricsCountFailuresOnly(t *testing.T) {
	d := openTestDB(t)
	ctx := t.Context()

	if _, err := d.CountUsers(ctx); err != nil {
		t.Fatal(err)
	}

	if err := d.DeleteUser(ctx, 42); err == nil {
		t.Fatal("DeleteUser of a missing user succeeded")
	}

	if n := testutil.CollectAndCount(d.metrics.duration); n != 2 {
		t.Fatalf("duration has %d series, want 2", n)
	}

	for pool, want := range map[string]float64{poolWrite: 0, poolRead: 0} {
		if got := testutil.ToFloat64(d.metrics.errors.WithLabelValues(pool)); got != want {
			t.Errorf("errors{pool=%q} = %v, want %v", pool, got, want)
		}
	}

	if err := d.reader().Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := d.CountUsers(ctx); err == nil {
		t.Fatal("CountUsers on a closed database succeeded")
	}

	if got := testutil.ToFloat64(d.metrics.errors.WithLabelValues(poolRead)); got != 1 {
		t.Errorf("errors{pool=%q} = %v, want 1", poolRead, got)
	}
}

func TestMetricsLint(t *testing.T) {
	d := openTestDB(t)

	for _, c := range d.Collectors() {
		problems, err := testutil.CollectAndLint(c)
		if err != nil {
			t.Fatal(err)
		}

		for _, p := range problems {
			t.Errorf("lint: %s: %s", p.Metric, p.Text)
		}
	}
}

func TestEveryCallIsObserved(t *testing.T) {
	unobserved := map[string]bool{
		"Close": true, "Collectors": true, "Ping": true, "JWTSecret": true,
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || !fn.Name.IsExported() || unobserved[fn.Name.Name] || !onDB(fn) {
				continue
			}

			if !startsObserved(fn) {
				t.Errorf("%s: DB.%s does not start with defer d.observe(...)()", fset.Position(fn.Pos()), fn.Name.Name)
			}
		}
	}
}

func onDB(fn *ast.FuncDecl) bool {
	star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}

	id, ok := star.X.(*ast.Ident)

	return ok && id.Name == "DB"
}

func startsObserved(fn *ast.FuncDecl) bool {
	if fn.Body == nil || len(fn.Body.List) == 0 {
		return false
	}

	d, ok := fn.Body.List[0].(*ast.DeferStmt)
	if !ok {
		return false
	}

	call, ok := d.Call.Fun.(*ast.CallExpr)
	if !ok {
		return false
	}

	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "observe" || len(call.Args) < 2 {
		return false
	}

	name, ok := call.Args[1].(*ast.BasicLit)

	return ok && name.Value == strconv.Quote(fn.Name.Name)
}

func TestDurationExemplar(t *testing.T) {
	d := openTestDB(t)
	tp := sdktrace.NewTracerProvider()

	ctx, span := tp.Tracer("test").Start(t.Context(), "parent")
	defer span.End()

	if _, err := d.CountUsers(ctx); err != nil {
		t.Fatal(err)
	}

	var m dto.Metric
	if err := d.metrics.duration.WithLabelValues(poolRead).(prometheus.Metric).Write(&m); err != nil {
		t.Fatal(err)
	}

	exemplars := m.GetHistogram().GetExemplars()
	for _, b := range m.GetHistogram().GetBucket() {
		if e := b.GetExemplar(); e != nil {
			exemplars = append(exemplars, e)
		}
	}

	for _, e := range exemplars {
		for _, l := range e.GetLabel() {
			if l.GetName() == "trace_id" && l.GetValue() == span.SpanContext().TraceID().String() {
				return
			}
		}
	}

	t.Fatal("no exemplar with the caller's trace ID")
}
