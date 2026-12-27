printf 'module example.com/two\n\ngo 1.25\n' | put go.mod
printf 'package main\nimport ("fmt"; "net/http"; "os")\nvar version = "none"\nfunc main() { http.ListenAndServe(":"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "version ", version) })) }\n' | put cmd/shop/main.go
printf 'package main\nfunc main() {}\n' | put cmd/other/main.go
printf '[services.web]\nkind = "web"\nbuild = "go build -ldflags=\\"-X main.version=seven\\" -o server ./cmd/shop"\n' | put oxarium.toml
text="version seven"
