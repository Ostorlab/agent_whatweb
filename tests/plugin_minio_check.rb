# Behavioral check for the MinIO plugin's Server-header match.
#
# Usage: ruby plugin_minio_check.rb <plugins directory>
# Exits 1 if a genuine MinIO / MinIO AIStor Server header does not match, or a
# lookalike header matches. When WHATWEB_BINARY is set, the header fixtures are
# also run through the real WhatWeb runtime.

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website dorks matches passive aggressive].freeze

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  ALLOWED.each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

plugins_directory = ARGV[0]
load File.join(plugins_directory, "minio.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "headers[server]" }

failures = []
failures << "plugin name is not MinIO" unless plugin.name == "MinIO"
failures << "plugin website is wrong" unless plugin.website == "https://min.io/"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no headers[server] match" if match.nil?
regexp = match && match[:regexp]
failures << "no regexp" if regexp.nil?

def server_matched?(regexp, headers)
  value = headers.find { |name, _| name.downcase == "server" }
  !value.nil? && value[1].match?(regexp)
end

# Each case: name => [expected_product, headers, http_status, content_type].
cases = {
  "MinIO AIStor Server header" => [true, { "Server" => "MinIO AIStor" }, 403, nil],
  "open-source MinIO Server header" => [true, { "Server" => "MinIO" }, 403, nil],
  "proxy-prepended Server header" => [true, { "Server" => "nginx/1.27.0, MinIO AIStor" }, 403, nil],
  "proxy-appended Server header" => [true, { "Server" => "MinIO, nginx/1.27.0" }, 403, nil],
  "other S3 server header" => [false, { "Server" => "Ceph" }, 200, nil],
  "minio-exporter Server header" => [false, { "Server" => "minio-exporter/0.1" }, 200, nil],
  "NotMinIO Server header" => [false, { "Server" => "NotMinIO" }, 200, nil],
  "no Server header" => [false, { "Content-Type" => "application/xml" }, 403, nil],
}

if regexp
  cases.each do |name, (expected, headers, _status, _content_type)|
    actual = server_matched?(regexp, headers)
    failures << "#{name}: expected #{expected}, got #{actual}" if actual != expected
  end
end

require "tempfile"

Tempfile.create(["minio_misspelled", ".rb"]) do |broken_plugin|
  broken_plugin.write(<<~RUBY)
    Plugin.define do
      name "Broken"
      websit "https://example.test"
    end
  RUBY
  broken_plugin.flush
  begin
    load broken_plugin.path
    failures << "misspelled DSL attribute in a plugin was accepted"
  rescue NoMethodError
    # expected: loading a plugin with an unknown DSL attribute fails
  end
end

abort failures.join("\n") unless failures.empty?
puts "minio: all #{cases.length} Server-header cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (expected, headers, status, content_type)|
    [name, ["", expected, nil, status, content_type, headers]]
  end
  check_whatweb_runtime("MinIO", "minio.rb", runtime_cases, plugins_directory)
end
