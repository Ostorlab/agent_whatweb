# Run passive product fixtures through an installed WhatWeb runtime.
# Cases contain body, expected product, expected version (nil means no version is
# expected), and optional HTTP status / content type (default text/html).
# For multi-plugin checks, pass arrays of plugin names and files: all files are
# installed together, no single-plugin `--plugins` filter is applied, and each
# case's expected product is the exact array of product names that must match.
require "fileutils"
require "json"
require "open3"
require "socket"
require "tmpdir"

def check_whatweb_runtime(plugin_name, plugin_file, cases, plugins_directory)
  plugin_names = plugin_name.is_a?(Array) ? plugin_name : [plugin_name]
  plugin_files = plugin_file.is_a?(Array) ? plugin_file : [plugin_file]
  abort "plugin names and files must have the same length" unless plugin_names.length == plugin_files.length

  # Match the Dockerfile's plugin installation in the configured host runtime.
  whatweb_root = File.dirname(ENV.fetch("WHATWEB_BINARY"))
  plugin_files.each do |file|
    FileUtils.cp(File.join(plugins_directory, file),
                 File.join(whatweb_root, "plugins"))
  end

  server = TCPServer.new("127.0.0.1", 0)
  fixtures = cases.values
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
        body, _, _, http_status, content_type, extra_headers =
          fixtures.fetch(path.delete_prefix("/").to_i)
        http_status ||= 200
        content_type ||= "text/html; charset=utf-8"
        extra_headers ||= {}
        reason = http_status == 401 ? "Unauthorized" : "OK"
        fixture_headers = extra_headers.map { |name, value| "#{name}: #{value}\r\n" }.join
        socket.write("HTTP/1.1 #{http_status} #{reason}\r\nContent-Type: #{content_type}\r\n" \
                     "#{fixture_headers}Content-Length: #{body.bytesize}\r\n" \
                     "Connection: close\r\n\r\n#{body}")
      ensure
        socket.close
      end
    end
  end

  begin
    Dir.mktmpdir("#{plugin_names.first.downcase}-whatweb") do |directory|
      output = File.join(directory, "results.json")
      urls = cases.keys.each_index.map { |index| "http://127.0.0.1:#{server.addr[1]}/#{index}" }
      command = ["ruby", ENV.fetch("WHATWEB_BINARY")]
      command << "--plugins=#{plugin_names.first}" if plugin_names.length == 1
      command.concat(["--color=never", "--aggression=1", "--log-json=#{output}", *urls])
      stdout, stderr, status = Open3.capture3(*command)
      abort stdout + stderr unless status.success?
      results = JSON.parse(File.read(output))
      abort "WhatWeb did not return every fixture" unless results.length == cases.length
      cases.each_with_index do |(name, (_, expected_product, expected_version, expected_status)), index|
        result = results.find { |entry| entry.fetch("target") == urls[index] }
        abort "real WhatWeb: #{name}: missing result" if result.nil?
        expected_status ||= 200
        abort "real WhatWeb: #{name}: wrong HTTP status" unless result.fetch("http_status") == expected_status
        if expected_product.is_a?(Array)
          actual = plugin_names.select { |product_name| result.fetch("plugins").key?(product_name) }.sort
          expected = expected_product.sort
          abort "real WhatWeb: #{name}: expected products #{expected.inspect}, got #{actual.inspect}" unless actual == expected
          expected.each do |product_name|
            versions = result.fetch("plugins").fetch(product_name).fetch("version", [])
            abort "real WhatWeb: #{name}: unexpected #{product_name} version #{versions.inspect}" unless versions.empty?
          end
        else
          actual = result.fetch("plugins").key?(plugin_names.first)
          abort "real WhatWeb: #{name}: expected #{expected_product}, got #{actual}" unless actual == expected_product
          plugin_match = result.fetch("plugins")[plugin_names.first]
          versions = plugin_match.nil? ? [] : plugin_match.fetch("version", [])
          expected_versions = expected_version.nil? ? [] : [expected_version]
          abort "real WhatWeb: #{name}: wrong version #{versions.inspect}" unless versions == expected_versions
        end
      end
      puts "real WhatWeb: all #{cases.length} #{plugin_names.join(', ')} cases passed"
    end
  ensure
    worker.kill
    worker.join
    server.close
  end
end
