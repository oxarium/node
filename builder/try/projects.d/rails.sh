# What `rails new` makes, with the memory that an app gets. Alone: on Postgres, with four databases: its own, the cache's,
# the queue's and the cables'. --sqlite: as it is made without a word more, files and all. --own: somebody has changed the
# Dockerfile that it brings, so its image is that one, with a web server in front and four processes for the jobs.
memory=256m how="-d postgresql"
case $name in *--sqlite) how="" ;; *--own) memory=1g ;; esac
ruby "gem install -N -q rails -v '~> 8.1.0' && rails new $name --name=shop -q $how && cd $name && bin/rails generate model note title:string -q"
case $name in *--own) sed -i 's/ libjemalloc2 / file libjemalloc2 /' "$made/$name/Dockerfile" ;; esac
put app/jobs/tell_job.rb <<'P'
class TellJob < ApplicationJob
  def perform = Note.create!(title: "told")
end
P
put app/controllers/notes_controller.rb <<'P'
require "net/http"

class NotesController < ApplicationController
  def index
    seen = Rails.cache.fetch("seen") { "kept in the cache" }
    render plain: "hello from rails: #{Note.count} notes, #{seen}, #{request.base_url}, by a proxy at #{request.remote_ip}"
  end

  def add
    Note.create!(title: "one")
    head :no_content
  end

  # The queue runs beside the site, and nobody has started it.
  def tell
    TellJob.perform_later
    40.times { Note.uncached { Note.exists?(title: "told") } ? break : sleep(0.25) }
    render plain: "the job has run: #{Note.uncached { Note.exists?(title: "told") }}"
  end

  def style
    path = URI("http://127.0.0.1:#{ENV.fetch("PORT")}#{helpers.asset_path("application.css")}")
    render plain: "the style answers #{Net::HTTP.get_response(path, { "X-Forwarded-Proto" => "https" }).code}"
  end
end
P
put config/routes.rb <<'P'
Rails.application.routes.draw do
  get "up" => "rails/health#show", as: :rails_health_check
  get "add" => "notes#add"
  get "tell" => "notes#tell"
  get "style" => "notes#style"
  root "notes#index"
end
P
text="hello from rails: 0 notes, kept in the cache, https://app.example.com"
also=("/up 200" "/style 200 answers 200" "/tell 200 has run: true" "/add 204" "/ 200 2 notes" "/nothing 404")
needs="SECRET_KEY_BASE database"
case $name in *--sqlite) needs="SECRET_KEY_BASE disk" text="hello from rails" adds="/add" kept="3 notes" ;; esac
