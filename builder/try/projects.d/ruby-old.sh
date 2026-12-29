# There is no such Ruby any more, and it is said before anything is built.
printf 'source "https://rubygems.org"\n\nruby "2.7.8"\n\ngem "sinatra"\n' | put Gemfile
echo 'require "sinatra"' | put app.rb
fails="it asks for Ruby 2.7.8, and there is 3.1"
