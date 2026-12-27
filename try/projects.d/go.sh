printf 'module example.com/shop\n\ngo 1.25\n' | put go.mod
printf 'package main\nimport ("fmt"; "net/http"; "os")\nfunc main() { http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello from go") }); http.ListenAndServe(":"+os.Getenv("PORT"), nil) }\n' | put main.go
text="hello from go"
