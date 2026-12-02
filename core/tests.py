from types import SimpleNamespace
from unittest import mock

from django.http import Http404
from django.template.loader import render_to_string
from django.test import RequestFactory, SimpleTestCase
from django.urls import resolve, reverse
from django.utils import timezone

from .models import Category, Post
from .views import legacy_post_redirect, post_or_page_detail


class PostUrlRoutingTests(SimpleTestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.category = Category(id=1, name="Action", slug="action")
        self.post = Post(
            id=1,
            title="Frosty Nights Santa Fights 2026",
            slug="frosty-nights-santa-fights-2026-movie-download",
            content="<p>Full movie post body.</p>",
            category=self.category,
            published_date=timezone.now(),
            is_published=True,
        )

    def test_get_absolute_url_has_no_category_prefix(self):
        self.assertEqual(
            self.post.get_absolute_url(),
            "/frosty-nights-santa-fights-2026-movie-download/",
        )
        self.assertEqual(
            reverse("post_detail", kwargs={"slug": self.post.slug}),
            "/frosty-nights-santa-fights-2026-movie-download/",
        )

    def test_get_absolute_url_works_even_without_category(self):
        post_no_cat = Post(title="No Category", slug="no-category-post", category=None)
        self.assertEqual(post_no_cat.get_absolute_url(), "/no-category-post/")

    def test_url_resolution_for_root_post_and_legacy_routes(self):
        root_match = resolve("/frosty-nights-santa-fights-2026-movie-download/")
        self.assertEqual(root_match.func, post_or_page_detail)
        self.assertEqual(
            root_match.kwargs,
            {"slug": "frosty-nights-santa-fights-2026-movie-download"},
        )

        legacy_match = resolve("/action/frosty-nights-santa-fights-2026-movie-download/")
        self.assertEqual(legacy_match.func, legacy_post_redirect)
        self.assertEqual(
            legacy_match.kwargs,
            {
                "category": "action",
                "slug": "frosty-nights-santa-fights-2026-movie-download",
            },
        )

    def test_post_or_page_detail_dispatches_to_post_when_post_exists(self):
        request = self.factory.get("/frosty-nights-santa-fights-2026-movie-download/")
        with (
            mock.patch("core.views.Post.objects.filter") as mock_filter,
            mock.patch("core.views.PostDetailView.as_view") as mock_as_view,
        ):
            mock_filter.return_value.exists.return_value = True
            mock_view = mock.Mock(return_value="post-response")
            mock_as_view.return_value = mock_view

            response = post_or_page_detail(
                request, slug="frosty-nights-santa-fights-2026-movie-download"
            )

        self.assertEqual(response, "post-response")
        mock_filter.assert_called_once_with(
            slug="frosty-nights-santa-fights-2026-movie-download"
        )
        mock_view.assert_called_once_with(
            request, slug="frosty-nights-santa-fights-2026-movie-download"
        )

    def test_post_or_page_detail_falls_back_to_page_when_post_missing(self):
        request = self.factory.get("/dmca-policy/")
        with (
            mock.patch("core.views.Post.objects.filter") as mock_filter,
            mock.patch("core.views.PageView") as mock_page_view,
        ):
            mock_filter.return_value.exists.return_value = False
            mock_page_view.return_value = "page-response"

            response = post_or_page_detail(request, slug="dmca-policy")

        self.assertEqual(response, "page-response")
        mock_page_view.assert_called_once_with(request, slug="dmca-policy")

    def test_legacy_category_post_url_redirects_permanently(self):
        request = self.factory.get(
            "/action/frosty-nights-santa-fights-2026-movie-download/?ref=1"
        )
        with mock.patch("core.views.get_object_or_404", return_value=self.post):
            response = legacy_post_redirect(
                request,
                category="action",
                slug="frosty-nights-santa-fights-2026-movie-download",
            )

        self.assertEqual(response.status_code, 301)
        self.assertEqual(
            response["Location"],
            "/frosty-nights-santa-fights-2026-movie-download/?ref=1",
        )

    def test_legacy_category_post_url_404_when_post_missing(self):
        request = self.factory.get("/action/missing-post/")
        with mock.patch("core.views.get_object_or_404", side_effect=Http404):
            with self.assertRaises(Http404):
                legacy_post_redirect(request, category="action", slug="missing-post")

    def test_templates_render_root_post_urls_without_category_prefix(self):
        request = self.factory.get("/")
        fake_post = SimpleNamespace(
            title=self.post.title,
            slug=self.post.slug,
            get_page_title=self.post.title,
            content=self.post.content,
            excerpt="Summary",
            thumbnail=None,
            category=self.category,
            published_date=self.post.published_date,
            is_external=False,
            enable_downloads=False,
            download_section_title="Download Links",
            qualities=SimpleNamespace(exists=lambda: False, all=lambda: []),
            subtitles=SimpleNamespace(exists=lambda: False, all=lambda: []),
            get_absolute_url=lambda: "/frosty-nights-santa-fights-2026-movie-download/",
        )
        site_settings = SimpleNamespace(
            site_title="Watch Latest Movies",
            site_name="247movies.ng",
        )
        expected_href = 'href="/frosty-nights-santa-fights-2026-movie-download/"'

        with (
            mock.patch(
                "core.context_processors.global_sidebar_context",
                return_value={"trending_posts": [], "recent_posts": [], "popular_tags": []},
            ),
            mock.patch(
                "core.context_processors.trending_posts_processor",
                return_value={"trending_posts": [], "selected_time_frame": "7days"},
            ),
            mock.patch(
                "ads.context_processors.ads_context",
                return_value={"ads_by_slug": {}},
            ),
            mock.patch(
                "core.context_processors.site_settings",
                return_value={"site_settings": site_settings},
            ),
        ):
            home_html = render_to_string(
                "core/home.html",
                {
                    "sections": [{"title": "Action", "posts": [fake_post], "id": 1}],
                    "page_obj": [fake_post],
                },
                request=request,
            )
            self.assertIn(expected_href, home_html)

            category_html = render_to_string(
                "core/category.html",
                {
                    "category": self.category,
                    "posts": [fake_post],
                },
                request=request,
            )
            self.assertIn(expected_href, category_html)

            search_html = render_to_string(
                "core/search.html",
                {
                    "query": "Frosty",
                    "results": [fake_post],
                },
                request=request,
            )
            self.assertIn(expected_href, search_html)

            tag_html = render_to_string(
                "core/tag_detail.html",
                {
                    "tag": SimpleNamespace(name="Holiday", slug="holiday"),
                    "posts": [fake_post],
                },
                request=request,
            )
            self.assertIn(expected_href, tag_html)

            detail_html = render_to_string(
                "core/post_detail.html",
                {
                    "post": fake_post,
                    "post_absolute_url": "https://247movies.ng/frosty-nights-santa-fights-2026-movie-download/",
                    "thumbnail_absolute_url": "https://247movies.ng/static/images/default_poster.jpg",
                    "related_posts": [fake_post],
                    "show_download_section": False,
                    "comments": [],
                    "comments_count": 0,
                },
                request=request,
            )
            self.assertIn(
                'action="/frosty-nights-santa-fights-2026-movie-download/"', detail_html
            )
            self.assertIn(expected_href, detail_html)
