# frozen_string_literal: true

module RedmeShield
  # Wire-compatible family tag sent in payloads.
  VERSION = '6-oss'
  # Which engine this is: 'oss' (MIT open-source package).
  EDITION = 'oss'
  # The exact release, reported in the User-Agent so a paired console can flag outdated installs.
  SDK_VERSION = '7.2.0'
end
