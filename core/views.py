from django.shortcuts import render, get_object_or_404, redirect
from django.views.generic import ListView, DetailView
from .models import (
    Post, PostSlugRedirect, PageSlugRedirect, Category, Comment,
    HomepageSection, DownloadQuality, Subtitle, Media, Page,
)
from .forms import CommentForm
from .seo import (
    absolute_url,
    build_article_json_ld,
    build_breadcrumb_json_ld,
    content_description,
    default_social_image,
    format_title,
    json_ld_text,
    post_description,
    post_title,
)
from django.db.models import Q
from django.core.paginator import Paginator
from django.http import Http404, HttpResponseRedirect, JsonResponse
from django.contrib.admin.views.decorators import staff_member_required
from taggit.models import Tag 
from .sitemaps import PostSitemap, CategorySitemap, TagSitemap, PageSitemap, StaticViewSitemap
from django.contrib.sitemaps.views import sitemap as sitemap_view
from django.http import HttpResponse
from django.urls import reverse
from django.core.paginator import Paginator, EmptyPage, PageNotAnInteger
from django.db.models import Q
from django.conf import settings
from django.template.response import TemplateResponse
from django.views.static import serve
from urllib.parse import urlparse

def home(request):
    # Get all active homepage sections
    sections = HomepageSection.objects.filter(enabled=True)
    
    # Prepare section data
    section_data = []
    for section in sections:
        posts = Post.objects.filter(
            is_published=True,
            category__in=section.categories.all()
        ).order_by('-published_date')[:6]  # 6 posts per section
        
        section_data.append({
            'title': section.title,
            'posts': posts,
            'id': section.id
        })
    
    # Get all other recent posts not in sections for pagination
    section_categories = [cat for section in sections for cat in section.categories.all()]
    other_posts_queryset = Post.objects.filter(
        is_published=True
    ).exclude(
        category__in=section_categories
    ).order_by('-published_date')
    
    # Handle search functionality
    query = request.GET.get('q')
    if query:
        other_posts_queryset = other_posts_queryset.filter(
            Q(title__icontains=query) | 
            Q(content__icontains=query) |
            Q(category__name__icontains=query) |
            Q(tags__name__icontains=query)  # Add this if you have tags
        ).distinct()
    
    # Set up pagination
    posts_per_page = 12  # Adjust this number as needed
    paginator = Paginator(other_posts_queryset, posts_per_page)
    
    page_number = request.GET.get('page', 1)
    try:
        page_obj = paginator.page(page_number)
    except PageNotAnInteger:
        # If page is not an integer, deliver first page
        page_obj = paginator.page(1)
    except EmptyPage:
        # If page is out of range, deliver last page
        page_obj = paginator.page(paginator.num_pages)
    
    context = {
        'sections': section_data,
        'page_obj': page_obj,  # Replace other_posts with page_obj
        'query': query,  # Pass search query to template
        'total_posts': paginator.count,  # Total number of posts
    }
    return render(request, 'core/home.html', context)

class CategoryView(ListView):
    model = Post
    template_name = 'core/category.html'
    paginate_by = 12
    context_object_name = 'posts'
    slug_url_kwarg = 'slug'  # Explicitly define the slug parameter name
    
    def get_queryset(self):
        # Optimized query with select_related and prefetch_related
        return Post.objects.filter(
            category__slug=self.kwargs[self.slug_url_kwarg],
            is_published=True
        ).select_related('category', 'author')\
         .prefetch_related('tags', 'qualities', 'subtitles')\
         .order_by('-published_date')
    
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        category_slug = self.kwargs[self.slug_url_kwarg]
        
        # Get category with one query and add to context
        context['category'] = get_object_or_404(
            Category.objects.only('name', 'slug', 'description', 'seo_title', 'seo_description', 'noindex'),
            slug=category_slug
        )
        
        category = context['category']
        title = category.seo_title or f'{category.name} Movies and TV Shows'
        description = category.seo_description or category.description or f'Browse the latest {category.name} movies and TV shows.'
        count = context['page_obj'].paginator.count
        noindex = category.noindex or count < settings.SEO_MIN_ARCHIVE_POSTS
        context.update({
            'seo_page_title': format_title(title),
            'seo_meta_description': content_description(category, description),
            'seo_social_title': title,
            'seo_social_description': content_description(category, description),
            'seo_robots': 'noindex, follow' if (
                getattr(settings, 'SEO_NOINDEX', False) or noindex
            ) else 'index, follow',
            'breadcrumbs': [('Home', '/'), (category.name, None)],
            'breadcrumb_json_ld': json_ld_text(build_breadcrumb_json_ld([
                ('Home', '/'), (category.name, None)
            ])),
        })
        return context



class PostDetailView(DetailView):
    model = Post
    template_name = 'core/post_detail.html'
    context_object_name = 'post'
    
    def get_object(self, queryset=None):
        return get_object_or_404(Post, slug=self.kwargs['slug'], is_published=True)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        post = self.object # 'self.object' is already set by DetailView's get_object()

        # --- START: ADDED OG/Twitter Absolute URL Logic ---
        # Calculate absolute URL for the post
        # post.get_absolute_url() returns a relative URL, e.g., /tornado-2025/
        post_absolute_url = absolute_url(post.canonical_url or post.get_absolute_url())
        context['post_absolute_url'] = post_absolute_url

        # Calculate absolute URL for the thumbnail
        if post.thumbnail:
            # post.thumbnail.url returns a relative URL, e.g., /media/thumbnails/my_image.jpg
            thumbnail_absolute_url = absolute_url(post.thumbnail.url)
            context['thumbnail_absolute_url'] = thumbnail_absolute_url
        else:
            # Construct the absolute URL for the default static image
            # Assumes your STATIC_URL leads to a publicly accessible directory
            context['thumbnail_absolute_url'] = default_social_image()
        # --- END: ADDED OG/Twitter Absolute URL Logic ---

        canonical = post_absolute_url
        image_url = absolute_url(post.social_image) if post.social_image else context['thumbnail_absolute_url']
        description = post_description(post)
        breadcrumbs = [('Home', '/')]
        if post.category:
            breadcrumbs.append((post.category.name, post.category.get_absolute_url()))
        breadcrumbs.append((post.title, None))
        context.update({
            'canonical_url': canonical,
            'thumbnail_absolute_url': image_url,
            'seo_page_title': format_title(post_title(post)),
            'seo_meta_description': description,
            'seo_social_title': post.social_title or post_title(post),
            'seo_social_description': post.social_description or description,
            'seo_social_image': image_url,
            'breadcrumbs': breadcrumbs,
            'seo_robots': (
                'noindex' if getattr(settings, 'SEO_NOINDEX', False) or post.noindex else 'index'
            ) + (
                ', nofollow' if getattr(settings, 'SEO_NOINDEX', False) or post.nofollow else ', follow'
            ),
            'post_json_ld': json_ld_text(build_article_json_ld(post, canonical, image_url, description)),
            'breadcrumb_json_ld': json_ld_text(build_breadcrumb_json_ld(breadcrumbs)),
        })


        # Download-related context
        download_data = {
            'related_posts': Post.objects.filter(
                category=post.category,
                is_published=True
            ).exclude(id=post.id)[:4],
            'has_downloads': post.enable_downloads,
            'download_section_title': post.download_section_title,
            'qualities': post.qualities.all() if post.enable_downloads else [],
            'subtitles': post.subtitles.all() if post.enable_downloads else [],
            'show_download_section': post.enable_downloads and (
                post.qualities.exists() or post.subtitles.exists()
            ),
            'current_category': post.category  # For breadcrumbs
        }

        # Comment-related context
        comment_data = {
            'comments': post.comments.filter(is_approved=True).order_by('-created_at'),
            'comment_form': CommentForm(),
            'comments_count': post.comments.filter(is_approved=True).count()
        }

        context.update({**download_data, **comment_data})
        return context

    def post(self, request, *args, **kwargs):
        """Handle comment submissions"""
        self.object = self.get_object()
        form = CommentForm(request.POST)
        
        if form.is_valid():
            comment = form.save(commit=False)
            comment.post = self.object
            comment.save()
            
            # Redirect back to the post URL
            return redirect('post_detail', slug=self.object.slug)
        
        # Invalid form - re-render with errors
        context = self.get_context_data()
        context['comment_form'] = form
        return self.render_to_response(context)
def search(request):
    query = request.GET.get('q')
    results = Post.objects.filter(
        Q(title__icontains=query) | 
        Q(content__icontains=query),
        is_published=True
    ).order_by('-published_date')
    
    paginator = Paginator(results, 12)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)
    
    return render(request, 'core/search.html', {
        'query': query,
        'page_obj': page_obj
    })
    
    

def search(request):  # Renamed to 'search' to match your original function name
    query = request.GET.get('q', '') # Changed 'query' to 'q' to match your original 'request.GET.get('q', '')'
    results = []
    page_obj = None
    is_paginated = False
    
    if query:
        # Search in title, content, and excerpt fields
        results = Post.objects.filter(
            Q(title__icontains=query) | 
            Q(content__icontains=query) | 
            Q(excerpt__icontains=query), # Added excerpt field
            is_published=True  # CHANGED THIS LINE: Used 'is_published' instead of 'status'
        ).order_by('-published_date')  # Order by newest first
        
        # Pagination
        paginator = Paginator(results, 12)  # Show 12 posts per page
        page_number = request.GET.get('page')
        
        try:
            page_obj = paginator.get_page(page_number)
            results = page_obj.object_list
            is_paginated = paginator.num_pages > 1
        except PageNotAnInteger:
            page_obj = paginator.get_page(1)
            results = page_obj.object_list
        except EmptyPage:
            page_obj = paginator.get_page(paginator.num_pages)
            results = page_obj.object_list
    
    context = {
        'query': query,
        'results': results,
        'page_obj': page_obj,
        'is_paginated': is_paginated,
    }
    
    return render(request, 'core/search.html', context) # Kept your original template name 'core/search.html'


@staff_member_required
def seo_duplicate_check(request):
    title = (request.GET.get('seo_title') or '').strip()
    description = (request.GET.get('seo_description') or '').strip()
    post_id = request.GET.get('post_id')
    queryset = Post.objects.filter(is_published=True)
    if post_id and post_id.isdigit():
        queryset = queryset.exclude(pk=int(post_id))
    duplicate_title = bool(title) and queryset.filter(
        Q(seo_title__iexact=title) | (
            Q(seo_title__in=['', None]) & Q(title__iexact=title)
        )
    ).exists()
    duplicate_description = bool(description) and queryset.filter(
        seo_description__iexact=description
    ).exists()
    return JsonResponse({
        'duplicate_title': duplicate_title,
        'duplicate_description': duplicate_description,
    })
def download_quality(request, pk):
    quality = get_object_or_404(DownloadQuality, pk=pk)
    quality.download_count += 1
    quality.save()
    return HttpResponseRedirect(quality.download_url)

def download_subtitle(request, pk):
    subtitle = get_object_or_404(Subtitle, pk=pk)
    subtitle.download_count += 1
    subtitle.save()
    return HttpResponseRedirect(subtitle.download_url)    
    
class TagDetailView(ListView):
    model = Post
    template_name = 'core/tag_detail.html'
    context_object_name = 'posts'
    paginate_by = 12

    def get_queryset(self):
        tag_slug = self.kwargs['slug']
        return Post.objects.filter(
            tags__slug=tag_slug,
            is_published=True
        ).order_by('-published_date')

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        tag = get_object_or_404(Tag, slug=self.kwargs['slug'])
        context['tag'] = tag
        count = context['page_obj'].paginator.count
        title = f'Posts tagged {tag.name}'
        description = f'Explore the latest movies and entertainment updates tagged {tag.name}.'
        context.update({
            'seo_page_title': format_title(title),
            'seo_meta_description': content_description(tag, description),
            'seo_social_title': title,
            'seo_social_description': content_description(tag, description),
            'seo_robots': 'noindex, follow' if (
                getattr(settings, 'SEO_NOINDEX', False) or count < settings.SEO_MIN_ARCHIVE_POSTS
            ) else 'index, follow',
            'breadcrumbs': [('Home', '/'), (f'Tag: {tag.name}', None)],
            'breadcrumb_json_ld': json_ld_text(build_breadcrumb_json_ld([
                ('Home', '/'), (f'Tag: {tag.name}', None)
            ])),
        })
        return context
    
def robots_txt(request):
    return render(request, 'robots.txt', content_type='text/plain')

def PageView(request, slug):
    page = Page.objects.filter(slug=slug, is_published=True).first()
    if page is None:
        redirect_row = PageSlugRedirect.objects.select_related('page').filter(
            old_slug=slug, page__is_published=True
        ).first()
        if redirect_row:
            return redirect(redirect_row.page.get_absolute_url(), permanent=True)
        raise Http404
    canonical = absolute_url(page.canonical_url or page.get_absolute_url())
    description = content_description(page, page.seo_description)
    page_json_ld = {
        '@context': 'https://schema.org',
        '@type': 'WebPage',
        '@id': canonical,
        'url': canonical,
        'name': page.seo_title or page.title,
        'description': description,
        'datePublished': page.published_date.isoformat() if page.published_date else None,
        'dateModified': page.updated_at.isoformat() if page.updated_at else None,
    }
    context = {
        'page': page,
        'canonical_url': canonical,
        'seo_page_title': format_title(page.seo_title or page.title),
        'seo_meta_description': description,
        'seo_social_title': page.seo_title or page.title,
        'seo_social_description': description,
        'breadcrumbs': [('Home', '/'), (page.title, None)],
        'seo_robots': (
            'noindex' if getattr(settings, 'SEO_NOINDEX', False) or page.noindex else 'index'
        ) + (
            ', nofollow' if getattr(settings, 'SEO_NOINDEX', False) or page.nofollow else ', follow'
        ),
        'page_json_ld': json_ld_text(page_json_ld),
        'breadcrumb_json_ld': json_ld_text(build_breadcrumb_json_ld([('Home', '/'), (page.title, None)])),
    }
    return render(request, 'core/page.html', context)


def post_or_page_detail(request, slug):
    """Serve posts at /<slug>/ while preserving published pages at /<slug>/."""
    if Post.objects.filter(slug=slug).exists():
        return PostDetailView.as_view()(request, slug=slug)
    old_url = PostSlugRedirect.objects.select_related('post').filter(
        old_slug=slug, post__is_published=True
    ).first()
    if old_url:
        return redirect(old_url.post.get_absolute_url(), permanent=True)
    old_page_url = PageSlugRedirect.objects.select_related('page').filter(
        old_slug=slug, page__is_published=True
    ).first()
    if old_page_url:
        return redirect(old_page_url.page.get_absolute_url(), permanent=True)
    return PageView(request, slug=slug)


def legacy_post_redirect(request, category, slug):
    """Permanently redirect legacy /<category>/<slug>/ post URLs to /<slug>/."""
    post = Post.objects.filter(slug=slug).first()
    if not post:
        redirect_row = PostSlugRedirect.objects.select_related('post').filter(
            old_slug=slug, post__is_published=True
        ).first()
        if not redirect_row:
            raise Http404
        post = redirect_row.post
    target_url = reverse('post_detail', kwargs={'slug': post.slug})
    query_string = request.META.get('QUERY_STRING')
    if query_string:
        target_url = f"{target_url}?{query_string}"
    return redirect(target_url, permanent=True)

class MediaListView(ListView):
    model = Media
    template_name = 'media/media_list.html' # Path to your template
    context_object_name = 'medias' # The name of the variable that will contain the list of media objects in your template
    ordering = ['-uploaded_at'] # Order by most recent upload

class MediaDetailView(DetailView):
    model = Media
    template_name = 'media/media_detail.html' # Path to your template
    context_object_name = 'media_item' # The name of the variable that will contain the single media object

def styled_sitemap(request):
    """
    Custom view to serve a styled sitemap index for human users.
    """
    sitemaps = {
        'blog': PostSitemap,
        'categories': CategorySitemap,
        'tags': TagSitemap,
        'pages': PageSitemap,
        'static': StaticViewSitemap,
    }
    
    canonical_domain = urlparse(getattr(settings, 'SITE_URL', '')).netloc
    sitemap_items = []
    for section, sitemap_class in sitemaps.items():
        sitemap = sitemap_class()
        protocol = sitemap.protocol or request.scheme
        location = '%s://%s%s' % (
            protocol,
            canonical_domain,
            reverse('django.contrib.sitemaps.views.sitemap', kwargs={'section': section}),
        )
        lastmod = sitemap.get_latest_lastmod()
        sitemap_items.append({'location': location, 'lastmod': lastmod})
        for page_number in range(2, sitemap.paginator.num_pages + 1):
            sitemap_items.append({
                'location': '%s?p=%s' % (location, page_number),
                'lastmod': lastmod,
            })

    response = TemplateResponse(
        request,
        'sitemap_index.xml',
        {'sitemaps': sitemap_items},
        content_type='application/xml',
    )
    response.render() 
    
    xml_content = response.content.decode('utf-8')
    
    # ⭐ FIX: The stylesheet link must be on a new line after the xml declaration.
    # The XML declaration must be the very first line of the document with no preceding characters.
    stylesheet_link = f'<?xml-stylesheet type="text/xsl" href="{ reverse("styled_sitemap_stylesheet") }"?>\n'
    
    # Find the position of the XML declaration and insert the stylesheet after it.
    # This is a more robust way to handle the insertion.
    insert_pos = xml_content.find('?>') + 2  # Find the end of the XML declaration
    
    styled_xml = xml_content[:insert_pos] + '\n' + stylesheet_link + xml_content[insert_pos:]
    
    return HttpResponse(styled_xml, content_type='application/xml')



from django.http import Http404
def sitemap_stylesheet(request):
    """
    View to serve the sitemap.xsl static file, with a check for the directory.
    """
    if not settings.STATICFILES_DIRS:
        # If STATICFILES_DIRS is empty, return a 404 or a clear message.
        raise Http404("STATICFILES_DIRS is not configured to serve sitemap.xsl.")
    
    # Safely access the first element of the list
    document_root = settings.STATICFILES_DIRS[0]
    
    return serve(request, 'sitemap.xsl', document_root=document_root, show_indexes=False)


def custom_404(request, exception):
    """Custom 404 handler that renders templates/404.html with status 404."""
    return render(request, '404.html', status=404)
