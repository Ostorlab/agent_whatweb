Plugin.define do
  name "RabbitMQ"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the RabbitMQ management web UI from its exact landing title and the management bundle it loads. The landing carries no release; the companion GHSA-cfvg-5q96-8mhm rule is a behavioural token-endpoint check, so version extraction from the landing is a gap."
  website "https://www.rabbitmq.com"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*RabbitMQ\s+Management\s*<\/title>)(?=.*js\/(?:management-ejs\.js|oidc-oauth\/bootstrap\.js))/mi,
      :name => "RabbitMQ management landing title and asset",
    },
  ]
end
