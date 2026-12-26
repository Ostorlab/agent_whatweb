# Behavioral check for the Xiu plugin's v1 management API usage document.
#
# Usage: ruby plugin_xiu_check.rb <plugins directory>
# Exits 1 if a real Xiu usage document does not match or a lookalike matches.

load File.join(File.dirname(__FILE__), "whatweb_plugin_stub.rb")

# The 0.13.0 and 0.14.0 release binaries both serve this exact document;
# the 0.13.0 capture is byte-identical, so one fixture represents both.
REAL_014 = <<~TEXT
  Usage of xiu http api:
                  ./api/query_whole_streams(get) query whole streams' information or top streams' information.
                  ./api/query_stream(post) query stream information by identifier and uuid.
                  ./api/kick_off_client(post) kick off client by publish/subscribe id.
TEXT

MISSING_KICK = <<~TEXT
  Usage of xiu http api:
                  ./api/query_whole_streams(get) query whole streams' information.
                  ./api/query_stream(post) query stream information by identifier and uuid.
TEXT
MISSING_WHOLE_STREAMS = <<~TEXT
  Usage of xiu http api:
                  ./api/query_stream(post) query stream information by identifier and uuid.
                  ./api/kick_off_client(post) kick off client by publish/subscribe id.
TEXT
MISSING_QUERY_STREAM = <<~TEXT
  Usage of xiu http api:
                  ./api/query_whole_streams(get) query whole streams' information or top streams' information.
                  ./api/kick_off_client(post) kick off client by publish/subscribe id.
TEXT
WRONG_METHOD = <<~TEXT
  Usage of xiu http api:
                  ./api/query_whole_streams(post) query whole streams' information or top streams' information.
                  ./api/query_stream(post) query stream information by identifier and uuid.
                  ./api/kick_off_client(post) kick off client by publish/subscribe id.
TEXT
OTHER_HEADING = <<~TEXT
  Usage of another media server api:
                  ./api/query_whole_streams(get) query whole streams' information.
                  ./api/query_stream(post) query stream information.
                  ./api/kick_off_client(post) kick off client.
TEXT
V2_HEALTH = '{"status":"ok"}'
V2_STREAMS = '{"stats":{"active_streams":0,"active_subscribers":0},"streams":[]}'
GENERIC = '<html><head><title>Xiu documentation</title></head><body>media server</body></html>'
DOCS_CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>Xiu documentation</title></head>
  <body><pre>Usage of xiu http api:
                  ./api/query_whole_streams(get) query whole streams' information or top streams' information.
                  ./api/query_stream(post) query stream information by identifier and uuid.
                  ./api/kick_off_client(post) kick off client by publish/subscribe id.</pre></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_xiu_check.rb <plugins directory>"
load File.join(plugins_directory, "xiu.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Xiu" unless plugin.name == "Xiu"
abort "expected website https://github.com/harlanc/xiu" unless plugin.website == "https://github.com/harlanc/xiu"

def match_for(plugin, page)
  plugin.matches.find do |match|
    next false unless match[:search] == "body"
    next false if match[:url]

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def page_matched?(plugin, page)
  !match_for(plugin, page).nil?
end

failures = []
failures << "0.14.0 usage document did not match" unless page_matched?(plugin, REAL_014)
failures << "usage document without the kick route matched" if page_matched?(plugin, MISSING_KICK)
failures << "usage document without the whole-streams route matched" if page_matched?(plugin, MISSING_WHOLE_STREAMS)
failures << "usage document without the query-stream route matched" if page_matched?(plugin, MISSING_QUERY_STREAM)
failures << "usage document with the wrong whole-streams method matched" if page_matched?(plugin, WRONG_METHOD)
failures << "other server heading matched" if page_matched?(plugin, OTHER_HEADING)
failures << "v2 health document matched" if page_matched?(plugin, V2_HEALTH)
failures << "v2 stream document matched" if page_matched?(plugin, V2_STREAMS)
failures << "generic HTML matched" if page_matched?(plugin, GENERIC)
failures << "documentation code sample matched" if page_matched?(plugin, DOCS_CODE_SAMPLE)

puts failures
exit(failures.empty? ? 0 : 1)
