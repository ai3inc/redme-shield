# frozen_string_literal: true

# Rewrites lib/redme_shield/data/ from the snapshot the other engines embed (written there by tools/gen_crawlers.py).
# Run it after that generator; test/test_vectors.rb fails while the two differ.
#
#   ruby ruby/tools/sync_spec.rb            # rewrite
#   ruby ruby/tools/sync_spec.rb --check    # exit 1 when the data files are out of date
require 'json'

root = File.expand_path('../..', __dir__)
src = File.read(File.join(root, 'node/redme-shield.mjs'), encoding: 'UTF-8')
literal = lambda do |rx|
  line = rx.match(src) or abort("snapshot line not found: #{rx.source}")
  JSON.parse(line[0][line[0].index('"')..line[0].rindex('"')])
end
files = {
  'crawlers.json' => literal.call(/^const CRAWLER_SPEC = JSON\.parse\(.*\);$/),
  'decoys.json' => literal.call(/^const DECOY_SPEC = JSON\.parse\(.*\);$/)
}
stale = 0
files.each do |name, text|
  file = File.join(root, 'ruby/lib/redme_shield/data', name)
  next if File.exist?(file) && File.read(file, encoding: 'UTF-8') == text

  stale += 1
  if ARGV.include?('--check')
    puts "out of date: ruby/lib/redme_shield/data/#{name}"
  else
    File.write(file, text)
    puts "rewritten: ruby/lib/redme_shield/data/#{name}"
  end
end
puts "ruby data is the snapshot of #{JSON.parse(files['crawlers.json'])['date']} (#{JSON.parse(files['decoys.json'])['paths'].size} decoy paths)" if stale.zero?
exit(stale.positive? && ARGV.include?('--check') ? 1 : 0)
