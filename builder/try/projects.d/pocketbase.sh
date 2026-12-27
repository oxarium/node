printf 'module example.com/shop\n\ngo 1.25\n' | put go.mod
put main.go <<'P'
package main

import (
	"log"

	"github.com/pocketbase/pocketbase"
)

func main() {
	if err := pocketbase.New().Start(); err != nil {
		log.Fatal(err)
	}
}
P
go mod tidy
needs="disk" path=/api/health text="API is healthy" adds=/api/health kept="API is healthy"
