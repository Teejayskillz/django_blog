import importlib
import json
import re
from types import SimpleNamespace

from django.contrib.auth import get_user_model
from django.db import connection
from django.db.migrations.loader import MigrationLoader
from django.test import TestCase, override_settings

import core.testing  # noqa: F401  (applies the Python 3.14 test-client patch)
from .models import Category, Page, PageSlugRedirect, Post, PostSlugRedirect


SITE = 'https://247movies.ng'
JSON_LD_RE = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.DOTALL)

@override_settings(SITE_URL=SITE, SEO_NOINDEX=False, BOTWALL_ENABLED=False)
class SeoImplementationTests(TestCase):
    def setUp(self):
        self.author = get_user_model().objects.create_user(
            username='seo-writer', password='test-password'
        )
        self.category = Category.objects.create(name='Reviews', slug='reviews')
        self.post = Post.objects.create(
            title='A Detailed Film Review',
            slug='detailed-film-review',
            content='<p>A detailed review with useful context, analysis, and recommendations.</p>',
            author=self.author,
            category=self.category,
        )

    def test_post_response_has_one_canonical_description_and_article_schema(self):
        response = self.client.get(self.post.get_absolute_url())
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context['post_json_ld'])
        self.assertTrue(any(template.name == 'core/post_detail.html' for template in response.templates))
        html = response.content.decode()
        self.assertEqual(html.count('<link rel="canonical"'), 1)
        self.assertEqual(html.count('<meta name="description"'), 1)
        self.assertIn(f'<link rel="canonical" href="{SITE}{self.post.get_absolute_url()}"', html)
        self.assertIn('property="og:url"', html)
        self.assertIn(f'<meta property="og:image" content="{SITE}/static/images/default_poster.jpg">', html)
        self.assertIn('name="twitter:card"', html)
        blocks = [json.loads(value) for value in JSON_LD_RE.findall(html)]
        articles = [block for block in blocks if block.get('@type') == 'BlogPosting']
        self.assertEqual(len(articles), 1, f'Unexpected JSON-LD blocks: {blocks!r}')
        article = articles[0]
        self.assertEqual(article['url'], f'{SITE}{self.post.get_absolute_url()}')
        self.assertEqual(article['author']['name'], 'seo-writer')
        self.assertEqual(article['publisher']['@id'], f'{SITE}/#organization')

    def test_search_is_noindex_but_published_post_is_indexable(self):
        search_html = self.client.get('/search/?q=review').content.decode()
        post_html = self.client.get(self.post.get_absolute_url()).content.decode()
        self.assertIn('noindex, follow', search_html)
        self.assertNotIn('noindex', post_html)

    def test_staff_duplicate_check_finds_titles_and_descriptions(self):
        Post.objects.create(
            title='A Competing Film Review',
            slug='competing-film-review',
            content='<p>A different review.</p>',
            author=self.author,
            category=self.category,
            seo_title='Search title duplicate',
            seo_description='Description duplicate for editor analysis.',
        )
        self.client.force_login(get_user_model().objects.create_user(
            username='seo-editor', password='test-password', is_staff=True
        ))

        response = self.client.get('/seo/duplicates/', {
            'seo_title': 'Search title duplicate',
            'seo_description': 'Description duplicate for editor analysis.',
            'post_id': self.post.pk,
        })

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {
            'duplicate_title': True,
            'duplicate_description': True,
        })

    def test_post_admin_loads_the_seo_editor(self):
        admin_user = get_user_model().objects.create_superuser(
            username='seo-admin', password='test-password'
        )
        self.client.force_login(admin_user)

        response = self.client.get('/admin/core/post/add/')

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'id_seo_focus_keyphrase')
        self.assertContains(response, 'core/js/seo-editor.js')

    def test_reconciliation_migration_skips_existing_columns_and_tables(self):
        migration_module = importlib.import_module(
            'core.migrations.0013_category_noindex_category_seo_description_and_more'
        )
        loader = MigrationLoader(connection)
        from_state = loader.project_state(('core', '0012_category_description'))
        operations = migration_module.Migration.operations
        existing_operations = [
            next(
                operation for operation in operations
                if isinstance(operation, migration_module.AddFieldIfMissing)
                and operation.model_name == model_name
                and operation.name == field_name
            )
            for model_name, field_name in (
                ('category', 'noindex'),
                ('page', 'noindex'),
                ('post', 'is_external'),
            )
        ]
        existing_model_operation = next(
            operation for operation in operations
            if isinstance(operation, migration_module.CreateModelIfMissing)
            and operation.name == 'FeedSource'
        )

        schema_editor = SimpleNamespace(connection=connection)
        for operation in existing_operations:
            to_state = from_state.clone()
            operation.state_forwards('core', to_state)
            operation.database_forwards('core', schema_editor, from_state, to_state)

        to_state = from_state.clone()
        existing_model_operation.state_forwards('core', to_state)
        existing_model_operation.database_forwards(
            'core', schema_editor, from_state, to_state
        )

    def test_thin_archives_are_noindex_and_valuable_categories_are_indexable(self):
        response = self.client.get('/category/reviews/')
        self.assertContains(response, 'noindex, follow')
        for index in range(2):
            Post.objects.create(
                title=f'Another Review {index}',
                slug=f'another-review-{index}',
                content='<p>Review content.</p>',
                author=self.author,
                category=self.category,
            )
        response = self.client.get('/category/reviews/')
        self.assertNotContains(response, 'noindex')

    def test_sitemap_uses_this_installation_domain_and_excludes_noindex_content(self):
        self.post.noindex = True
        self.post.save(update_fields=['noindex'])
        page = Page.objects.create(
            title='About This Site', slug='about', content='<p>About the site.</p>'
        )
        sitemap = self.client.get('/sitemap.xml')
        self.assertEqual(sitemap.status_code, 200)
        self.assertNotIn(self.post.slug, sitemap.content.decode())
        page_sitemap = self.client.get('/sitemap-pages.xml').content.decode()
        self.assertIn(f'{SITE}{page.get_absolute_url()}', page_sitemap)
        self.assertIn(f'{SITE}/sitemap-pages.xml', sitemap.content.decode())
        robots = self.client.get('/robots.txt').content.decode()
        self.assertIn(f'Sitemap: {SITE}/sitemap.xml', robots)
        self.assertNotIn('hypeblog9jatv.com.ng', robots)

    def test_changed_post_slug_redirects_permanently(self):
        self.post.slug = 'updated-film-review'
        self.post.save(update_fields=['slug'])
        self.assertTrue(PostSlugRedirect.objects.filter(
            old_slug='detailed-film-review', post=self.post
        ).exists())
        response = self.client.get('/detailed-film-review/')
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response['Location'], self.post.get_absolute_url())

    def test_changed_page_slug_redirects_permanently(self):
        page = Page.objects.create(title='About', slug='about', content='<p>About.</p>')
        page.slug = 'about-the-site'
        page.save(update_fields=['slug'])

        self.assertTrue(PageSlugRedirect.objects.filter(old_slug='about', page=page).exists())
        response = self.client.get('/about/')
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response['Location'], page.get_absolute_url())

    def test_sitewide_noindex_stops_publishing_the_sitemap(self):
        with override_settings(SEO_NOINDEX=True):
            robots = self.client.get('/robots.txt').content.decode()
            self.assertNotIn('Disallow: /\n', robots)
            self.assertNotIn('Sitemap:', robots)
            self.assertNotIn(self.post.slug, self.client.get('/sitemap.xml').content.decode())
