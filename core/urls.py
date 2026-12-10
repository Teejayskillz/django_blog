from django.urls import path
from django.views.generic.base import RedirectView
from .views import (
    home, CategoryView, PostDetailView, search, download_quality,
    download_subtitle, TagDetailView, PageView, MediaListView,
    MediaDetailView, post_or_page_detail, legacy_post_redirect, seo_duplicate_check
)

urlpatterns = [
    path('', home, name='home'),
    path('search/', search, name='search'),
    path('seo/duplicates/', seo_duplicate_check, name='seo_duplicate_check'),

    # ✅ CORRECTED: Use <str:slug> for flexibility
    path('category/<str:slug>/', CategoryView.as_view(), name='category'),
    path('tag/<str:slug>/', TagDetailView.as_view(), name='tag_detail'),
    
    path('download/quality/<int:pk>/', download_quality, name='download_quality'),
    path('download/subtitle/<int:pk>/', download_subtitle, name='download_subtitle'),

    path('posts/<slug:slug>/', RedirectView.as_view(
        pattern_name='post_detail',
        permanent=True,
        query_string=True
    )),

    path('media/', MediaListView.as_view(), name='media_list'),
    path('media/<int:pk>/', MediaDetailView.as_view(), name='media_detail'),

    # Root-level post and page URLs: /<slug>/
    path('<str:slug>/', post_or_page_detail, name='post_detail'),
    path('<str:slug>/', PageView, name='page_view'),

    # Permanent redirect for legacy /<category>/<slug>/ post URLs
    path('<str:category>/<str:slug>/', legacy_post_redirect, name='legacy_post_redirect'),
]