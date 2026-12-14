# Redme Shield for Ruby

Open-source AI hacking shield. Zero-dependency Rack middleware (Rails, Sinatra, any Rack app) that puts decoys
on the paths hackers look for and blocks whoever touches one. Known search and AI crawlers get through. It is the same
engine as the Node.js, Python, Go and PHP packages and runs the same shared test vectors. Unpaired, it makes no network call.

```bash
bundle add redme-shield
bundle exec redme-shield init --offline   # writes an installation seed to .env; no account, no network
```

```ruby
# config.ru (Rack, Sinatra). Rails needs nothing: the gem adds the middleware first in the stack.
require 'redme_shield'
use RedmeShield::Middleware
```

```bash
bundle exec redme-shield doctor
```

Ruby 3.1 or newer. Full documentation: <https://github.com/ai3inc/redme-shield/blob/main/docs/ruby.md>.
Security reports: support@redme.ai. MIT License.
