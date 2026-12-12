# Behavioral checks for the Horilla login fingerprint marker conjunction.
# Usage: ruby plugin_horilla_check.rb <plugins directory>

class Plugin
  @plugins = []
  class << self
    attr_reader :plugins
    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end
  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end
  def method_missing(*_args); end
end
plugins_directory = ARGV.fetch(0)
load File.join(plugins_directory, 'horilla.rb')
regex = Plugin.plugins.fetch(0).matches.fetch(0).fetch(:regexp)
cases = {
  'theme and form' => ['<form id="passwordLoginForm"><div class="oh-onboarding-card"></div></form>', true],
  'logo before form' => ["<img alt='Horilla'>\n<form id='passwordLoginForm'></form>", true],
  'multiline theme and form' => ["<div class=\"oh-onboarding-card\">\n<form id=\"passwordLoginForm\">\n</form></div>", true],
  'case-insensitive markers' => ['<FORM ID="PASSWORDLOGINFORM"><IMG ALT="HORILLA"></FORM>', true],
  'form-only lookalike' => ['<form id="passwordLoginForm"><img alt="Other"></form>', false],
  'logo-only page' => ['<img alt="Horilla"><p>Welcome</p>', false],
  'theme-only page' => ['<div class="oh-onboarding-card">Welcome</div>', false],
  'other product' => ['<form id="loginForm"><img alt="Other"></form>', false],
}
failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(regex).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
abort failures.join("\n") unless failures.empty?
puts "horilla: #{cases.size} cases passed"


# Exercise the same upstream runtime and plugin installation as the Dockerfile in CI.
if ENV.key?("WHATWEB_BINARY")
  require "fileutils"
  require "json"
  require "open3"
  require "socket"
  require "tmpdir"

  # The Dockerfile copies the plugins into WhatWeb at image build. The host
  # pytest workflow installs a WhatWeb checkout without this new plugin, so
  # install it next to the configured binary before the runtime check.
  whatweb_root = File.dirname(ENV.fetch("WHATWEB_BINARY"))
  FileUtils.cp(File.join(plugins_directory, "horilla.rb"),
               File.join(whatweb_root, "plugins"))

  server = TCPServer.new("127.0.0.1", 0)
  fixtures = cases.values.map(&:first)
  worker = Thread.new do
    loop do
      socket = server.accept
      begin
        request = socket.gets
        next if request.nil?
        path = request.split.fetch(1)
        while (line = socket.gets) && line != "\r\n"
          # Consume the request headers before writing the response.
        end
        body = fixtures.fetch(path.delete_prefix("/").to_i)
        socket.write("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n" \
                     "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
      ensure
        socket.close
      end
    end
  end

  begin
    Dir.mktmpdir("horilla-whatweb") do |directory|
      output = File.join(directory, "results.json")
      urls = cases.keys.each_index.map { |index| "http://127.0.0.1:#{server.addr[1]}/#{index}" }
      stdout, stderr, status = Open3.capture3(
        "ruby", ENV.fetch("WHATWEB_BINARY"), "--plugins=Horilla", "--color=never",
        "--aggression=1", "--log-json=#{output}", *urls
      )
      abort stdout + stderr unless status.success?
      results = JSON.parse(File.read(output))
      abort "WhatWeb did not return every fixture" unless results.length == cases.length
      cases.each_with_index do |(name, (_, expected_product)), index|
        result = results.find { |entry| entry.fetch("target") == urls[index] }
        actual = result && result.fetch("plugins").key?("Horilla")
        abort "real WhatWeb: #{name}: expected #{expected_product}, got #{actual}" unless actual == expected_product
      end
      puts "real WhatWeb: all #{cases.length} Horilla cases passed"
    end
  ensure
    worker.kill
    worker.join
    server.close
  end
end
