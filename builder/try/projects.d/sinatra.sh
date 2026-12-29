printf "source 'https://rubygems.org'\n\ngem 'sinatra'\ngem 'puma'\ngem 'rackup'\n" | put Gemfile
in=$name ruby "bundle lock"
put app.rb <<'P'
require "sinatra"

get("/") { "hello from sinatra, #{ENV["GREETING"]}, at #{request.base_url}" }
P
text="hello from sinatra, hi, at https://app.example.com" also=("/nothing 404")
