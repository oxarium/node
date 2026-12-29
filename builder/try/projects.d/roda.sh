# No Rails: a config.ru, Roda and Sequel, with a gem that is compiled.
printf 'source "https://rubygems.org"\n\ngem "roda"\ngem "sequel"\ngem "pg"\ngem "puma"\ngem "bcrypt"\n' | put Gemfile
in=$name ruby "bundle lock"
put app.rb <<'P'
require "bcrypt"
require "roda"
require "sequel"

DB = Sequel.connect(ENV.fetch("DATABASE_URL"))

class App < Roda
  route do |r|
    r.root { "hello from roda #{DB.get(Sequel.lit("40 + 2"))}, #{BCrypt::Password.create("word", cost: 4) == "word"}" }
  end
end
P
printf 'require_relative "app"\n\nrun App.freeze.app\n' | put config.ru
text="hello from roda 42, true" needs="database"
