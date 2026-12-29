# From a Mac: its list of gems knows no Linux. An older Ruby, named to the last digit, JavaScript by esbuild, and files that
# visitors send, which want a disk beside the database.
memory=256m
with=3.2.11 ruby "gem install -N -q rails -v '~> 7.2.0' && rails new $name --name=shop -q -d postgresql --skip-javascript && cd $name &&
  echo 'gem \"jsbundling-rails\"' >> Gemfile && bundle install --quiet && bin/rails generate model note title:string -q && bundle lock --add-platform arm64-darwin-24 &&
  for on in \$(sed -n '/^PLATFORMS/,/^\$/p' Gemfile.lock | grep linux); do bundle lock --remove-platform \$on; done"
sed -i '2i ruby "3.2.2"' "$made/$name/Gemfile"; echo 3.2.2 | put .ruby-version
sed -i '/^BUNDLED WITH$/,$d' "$made/$name/Gemfile.lock"; printf 'RUBY VERSION\n   ruby 3.2.2p53\n\nBUNDLED WITH\n   2.7.1\n' >> "$made/$name/Gemfile.lock"
echo '{"private": true, "scripts": {"build": "esbuild app/javascript/application.js --bundle --outdir=app/assets/builds"}, "dependencies": {"esbuild": "0.27.0"}}' | put package.json
lock
echo 'document.title = "made by esbuild"' | put app/javascript/application.js
printf '//= link_directory ../stylesheets .css\n//= link_tree ../builds\n' | put app/assets/config/manifest.js; echo | put app/assets/builds/.keep
printf 'class Note < ApplicationRecord\n  has_one_attached :picture\nend\n' | put app/models/note.rb
put app/controllers/notes_controller.rb <<'P'
class NotesController < ApplicationController
  def index = render(plain: "hello from rails #{Rails.version[0]} on #{RUBY_VERSION[0, 3]}: #{Note.count} notes")
  def script = redirect_to(helpers.asset_path("application.js"))
end
P
printf 'Rails.application.routes.draw do\n  root "notes#index"\n  get "script" => "notes#script"\nend\n' | put config/routes.rb
text="hello from rails 7 on 3.2: 0 notes" also=("/script 302 /assets/application-")
needs="SECRET_KEY_BASE database disk"
