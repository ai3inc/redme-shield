# frozen_string_literal: true

module RedmeShield
  # Rails integration, loaded automatically with the gem: the middleware goes first in the stack, REDME_SHIELD_*
  # lines of the application's .env are read (when they are not in the environment already), and a decoy rule never
  # applies to a path the application has a route or a file in public/ for.
  class Railtie < ::Rails::Railtie
    initializer 'redme_shield.middleware', before: :build_middleware_stack do |app|
      RedmeShield.load_env(app.root.join('.env').to_s)
      real_path = lambda do |path|
        found = false
        begin
          # A route for any method counts: a POST-only route is a real path too.
          %w[GET POST PUT PATCH DELETE].each do |verb|
            req = ActionDispatch::Request.new(::Rack::MockRequest.env_for(path, method: verb))
            app.routes.router.recognize(req) do |route, _params|
              spec = route.path.spec.to_s
              # A catch-all (`*path`) or a route that starts with a parameter serves anything; it does not make a path real.
              found = true unless spec.start_with?('/*', '/:', '(')
            end
            break if found
          end
        rescue NoMethodError, ArgumentError
          # Another Rails version: ask through the public API (a catch-all route then counts as real).
          found = begin
            app.routes.recognize_path(path, method: :get) && true
          rescue StandardError
            false
          end
        end
        found
      end
      app.middleware.insert_before 0, RedmeShield::Middleware, env_file: false, public_dir: app.paths['public'].first.to_s, real_path: real_path
    end
  end
end
