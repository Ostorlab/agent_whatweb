# Behavioral check for the Sozoro Bridge CORS header plugin markers.
#
# Usage: ruby plugin_sozoro_bridge_check.rb <plugins directory>
# Exits 1 if a genuine Sozoro Bridge root response does not match, or a
# lookalike matches. When WHATWEB_BINARY is set, the header fixtures are also
# run through the real WhatWeb runtime.
require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_sozoro_bridge_check.rb <plugins directory>"
load File.join(plugins_directory, "sozoro_bridge.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find do |candidate|
  candidate[:search] == "headers[access-control-expose-headers]"
end

failures = []
failures << "plugin name is not Sozoro Bridge" unless plugin.name == "Sozoro Bridge"
failures << "plugin website is wrong" unless plugin.website == "https://github.com/K9i-0/sozoro"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no headers[access-control-expose-headers] match" if match.nil?
regexp = match && match[:regexp]
failures << "no regexp" if regexp.nil?

def expose_matched?(regexp, headers)
  value = headers.find { |name, _| name.downcase == "access-control-expose-headers" }
  !value.nil? && value[1].match?(regexp)
end

REAL_EXPOSE = "Accept-Ranges, Content-Length, Content-Range, " \
               "X-File-SHA256, X-Received-Bytes"

# Each case: name => [expected_product, headers, http_status, content_type].
cases = {
  "real 1.162.1 root 404 exposure headers" => [
    true, { "Access-Control-Expose-Headers" => REAL_EXPOSE }, 404, "text/plain",
  ],
  "real 1.162.2 root 401 exposure headers" => [
    true, { "Access-Control-Expose-Headers" => REAL_EXPOSE }, 401, "application/json",
  ],
  "proxy-appended expose headers" => [
    true, { "Access-Control-Expose-Headers" => "#{REAL_EXPOSE}, X-Proxy-Trace" }, 404, "text/plain",
  ],
  "reversed custom expose headers" => [
    true, { "Access-Control-Expose-Headers" => "X-Received-Bytes, X-File-SHA256" },
    404, "text/plain",
  ],
  "interleaved custom expose headers" => [
    true,
    { "Access-Control-Expose-Headers" => "Accept-Ranges, X-File-SHA256, X-Proxy-Trace, X-Received-Bytes" },
    404, "text/plain",
  ],
  "lowercased custom expose headers" => [
    true, { "Access-Control-Expose-Headers" => "Accept-Ranges, x-file-sha256, x-received-bytes" },
    404, "text/plain",
  ],
  "custom header names only as prefixes of other names" => [
    false, { "Access-Control-Expose-Headers" => "X-File-SHA256-Backup, X-Received-Bytes-Old" },
    200, "text/plain",
  ],
  "generic Node 404" => [
    false, { "Content-Type" => "text/plain" }, 404, "text/plain",
  ],
  "plain CORS expose headers" => [
    false, { "Access-Control-Expose-Headers" => "Content-Length, Content-Range" },
    200, "text/plain",
  ],
  "only X-File-SHA256" => [
    false, { "Access-Control-Expose-Headers" => "Content-Range, X-File-SHA256" },
    200, "text/plain",
  ],
  "only X-Received-Bytes" => [
    false, { "Access-Control-Expose-Headers" => "Content-Range, X-Received-Bytes" },
    200, "text/plain",
  ],
  "empty expose headers" => [
    false, { "Access-Control-Expose-Headers" => "" }, 200, "text/plain",
  ],
}

if regexp
  cases.each do |name, (expected, headers, _status, _content_type)|
    actual = expose_matched?(regexp, headers)
    failures << "#{name}: expected #{expected}, got #{actual}" if actual != expected
  end
end

abort failures.join("\n") unless failures.empty?
puts "sozoro_bridge: all #{cases.length} CORS header cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (expected, headers, status, content_type)|
    [name, ["", expected, nil, status, content_type, headers]]
  end
  check_whatweb_runtime("Sozoro Bridge", "sozoro_bridge.rb", runtime_cases, plugins_directory)
end
