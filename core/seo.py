import json
import re

from django.conf import settings
from django.utils.html import strip_tags

_TEMPLATE_TAG_RE = re.compile(r'\{\{.*?\}\}|\{%.*?%\}')
_WHITESPACE_RE = re.compile(r'\s+')


def site_root():
    return (getattr(settings, 'SITE_URL', '') or '').rstrip('/')


def absolute_url(path):
    if not path:
        return ''
    if path.startswith(('http://', 'https://')):
        return path
    if not path.startswith('/'):
        path = '/' + path
    return f'{site_root()}{path}' if site_root() else path


def clean_text(value):
    value = _TEMPLATE_TAG_RE.sub(' ', value or '')
    return _WHITESPACE_RE.sub(' ', strip_tags(value)).strip()


def truncate(text, limit):
    text = clean_text(text)
    if len(text) <= limit:
        return text
    trimmed = text[:limit + 1]
    boundary = trimmed.rfind(' ')
    return trimmed[:boundary if boundary >= limit // 2 else limit].rstrip(' ,;:-') + '…'


def post_title(post):
    return truncate(post.seo_title or post.title, 110)


def content_description(obj, explicit='', limit=160):
    for candidate in (explicit, getattr(obj, 'excerpt', ''), getattr(obj, 'content', '')):
        text = clean_text(candidate)
        if len(text) >= 25:
            return truncate(text, limit)
    return getattr(settings, 'SEO_DEFAULT_DESCRIPTION', '')


def post_description(post):
    return content_description(post, getattr(post, 'seo_description', ''))


def canonical_url(obj):
    return absolute_url(getattr(obj, 'canonical_url', '') or obj.get_absolute_url())


def default_social_image():
    return absolute_url(getattr(settings, 'SEO_SOCIAL_IMAGE_URL', '/static/images/default_poster.jpg'))


def format_title(title):
    template = getattr(settings, 'SEO_TITLE_TEMPLATE', '{title} | {site_name}')
    site_name = getattr(settings, 'SEO_SITE_NAME', '247movies.ng')
    return truncate(template.replace('{title}', clean_text(title)).replace('{site_name}', site_name), 255)


def json_ld_text(data):
    if not data:
        return ''
    return json.dumps(data, ensure_ascii=False, separators=(',', ':')).replace(
        '<', '\\u003c'
    ).replace('>', '\\u003e').replace('&', '\\u0026')


def build_site_json_ld():
    root = site_root()
    if not root:
        return {}
    name = getattr(settings, 'SEO_SITE_NAME', '247movies.ng')
    organization_id = f'{root}/#organization'
    return {
        '@context': 'https://schema.org',
        '@graph': [
            {
                '@type': 'Organization',
                '@id': organization_id,
                'name': name,
                'url': f'{root}/',
                'logo': {'@type': 'ImageObject', 'url': absolute_url(
                    getattr(settings, 'SEO_LOGO_URL', '/static/images/apple-touch-icon.png')
                )},
            },
            {
                '@type': 'WebSite',
                '@id': f'{root}/#website',
                'url': f'{root}/',
                'name': name,
                'inLanguage': 'en',
                'publisher': {'@id': organization_id},
            },
        ],
    }


def build_article_json_ld(post, canonical, image_url, description):
    data = {
        '@context': 'https://schema.org',
        '@type': 'BlogPosting',
        'mainEntityOfPage': {'@type': 'WebPage', '@id': canonical},
        'headline': post_title(post),
        'description': description,
        'url': canonical,
        'datePublished': post.published_date.isoformat() if post.published_date else None,
        'dateModified': post.updated_at.isoformat() if post.updated_at else None,
        'inLanguage': 'en',
        'author': {
            '@type': 'Person',
            'name': post.author.get_full_name() or post.author.username,
        },
        'publisher': {'@id': f'{site_root()}/#organization'},
    }
    if image_url:
        data['image'] = [image_url]
    if post.category:
        data['articleSection'] = post.category.name
    tags = list(post.tags.values_list('name', flat=True))
    if tags:
        data['keywords'] = ', '.join(tags)
    return {key: value for key, value in data.items() if value not in (None, '', [])}


def build_breadcrumb_json_ld(breadcrumbs):
    items = []
    for position, (name, path) in enumerate(breadcrumbs, 1):
        item = {'@type': 'ListItem', 'position': position, 'name': name}
        if path:
            item['item'] = absolute_url(path)
        items.append(item)
    return {'@context': 'https://schema.org', '@type': 'BreadcrumbList', 'itemListElement': items}
