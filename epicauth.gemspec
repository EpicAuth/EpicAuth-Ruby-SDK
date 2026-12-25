# frozen_string_literal: true

require_relative "lib/epicauth/version"

Gem::Specification.new do |spec|
  spec.name = "epicauth"
  spec.version = EpicAuth::VERSION
  spec.authors = ["EpicAuth"]
  spec.email = ["support@epicauth.cc"]

  spec.summary = "Official Ruby SDK for EpicAuth API v1.3"
  spec.description = "Official zero-dependency Ruby SDK for EpicAuth — licensing, user authentication, " \
                     "HWID locking, remote variables, protected files, webhooks, and Ed25519-verified sessions."
  spec.homepage = "https://github.com/EpicAuth/EpicAuth-Ruby-SDK"
  spec.license = "Elastic-2.0"
  spec.required_ruby_version = ">= 3.1.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/releases"
  spec.metadata["documentation_uri"] = "#{spec.homepage}#readme"
  spec.metadata["bug_tracker_uri"] = "#{spec.homepage}/issues"
  spec.metadata["rubygems_mfa_required"] = "true"

  spec.files = Dir.glob(
    %w[
      lib/**/*.rb
      docs/**/*.md
      examples/**/*.rb
      LICENSE
      README.md
      AGENTS.md
      llms.txt
    ]
  )

  spec.require_paths = ["lib"]
end
