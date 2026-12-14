# frozen_string_literal: true

require_relative 'lib/redme_shield/version'

Gem::Specification.new do |spec|
  spec.name = 'redme-shield'
  spec.version = RedmeShield::SDK_VERSION
  spec.authors = ['AI3 Inc.']
  spec.email = ['support@redme.ai']
  spec.summary = 'Open-source AI hacking shield: zero-dependency Rack middleware that puts decoys on the paths hackers look for and blocks whoever touches one.'
  spec.description = 'Open-source AI hacking shield. Rack middleware for Rails, Sinatra and any Rack app: it puts decoys on the paths hackers look for and blocks whoever touches one. Search engines, link previews and known AI crawlers get through, and nothing leaves your server unless you connect it to Redme Shield Pro or Ultra. The same checks as the Node.js, Python, Go and PHP packages.'
  spec.homepage = 'https://redme.ai/open-source'
  spec.license = 'MIT'
  spec.required_ruby_version = '>= 3.1'
  spec.metadata = {
    'homepage_uri' => spec.homepage,
    'source_code_uri' => 'https://github.com/ai3inc/redme-shield/tree/main/ruby',
    'bug_tracker_uri' => 'https://github.com/ai3inc/redme-shield/issues',
    'changelog_uri' => 'https://github.com/ai3inc/redme-shield/blob/main/CHANGELOG.md',
    'documentation_uri' => 'https://github.com/ai3inc/redme-shield/blob/main/docs/ruby.md',
    'rubygems_mfa_required' => 'true'
  }
  # An allow-list: the engine, its two data files, the command and the licence. Tests and tools are not packaged.
  spec.files = %w[
    LICENSE README.md exe/redme-shield
    lib/redme-shield.rb lib/redme_shield.rb
    lib/redme_shield/cli.rb lib/redme_shield/cloud.rb lib/redme_shield/crawlers.rb lib/redme_shield/http.rb
    lib/redme_shield/known_crawlers.rb lib/redme_shield/middleware.rb lib/redme_shield/net.rb lib/redme_shield/railtie.rb
    lib/redme_shield/shared_state.rb lib/redme_shield/shield.rb lib/redme_shield/version.rb
    lib/redme_shield/data/crawlers.json lib/redme_shield/data/decoys.json
  ]
  spec.bindir = 'exe'
  spec.executables = ['redme-shield']
  spec.require_paths = ['lib']
end
