from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, logout
from django.contrib.auth.models import User
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.db import connection
from .models import Note, UserProfile


def register_view(request):
    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        confirm_password = request.POST.get('confirm_password', '')
        security_answer = request.POST.get('security_answer', '').strip()

        if not username or not password:
            messages.error(request, 'Username and password are required.')
            return render(request, 'notes/register.html')

        if password != confirm_password:
            messages.error(request, 'Passwords do not match.')
            return render(request, 'notes/register.html')

        if not security_answer:
            messages.error(request, 'Security answer is required.')
            return render(request, 'notes/register.html')

        if User.objects.filter(username=username).exists():
            messages.error(request, 'Username not available.')
            return render(request, 'notes/register.html')

        # FLAW 4 (A02:2021 - Cryptographic Failures): see lines 86, 102
        # Password stored as plain text.
        # User.objects.create() writes the password field directly without hashing.
        # Anyone with database read access sees every user's password.
        user = User.objects.create(username=username, password=password)
        # FIX:
        # Use create_user() which applies PBKDF2+SHA256:
        # user = User.objects.create_user(username=username, password=password)
        UserProfile.objects.create(user=user, security_answer=security_answer)
        messages.success(request, 'Account created, You can now log in.')
        return redirect('login')

    return render(request, 'notes/register.html')


# FLAW 3 (A04:2021 - Insecure Design): Password reset via security question.
# Security questions are explicitly prohibited by NIST 800-63b and the OWASP ASVS
# because answers can be guessed, researched from social media, or known by people
# close to the user. The recovery mechanism itself is the vulnerability — no
# implementation detail can fix an insecure design; the whole approach must be removed.
#
# FIX: The entire security question feature must be removed across the codebase:
#   1. Delete this view (forgot_password_view) entirely.
#   2. In models.py, remove the UserProfile model and its migration.
#   3. In register_view (above), remove the security_answer field collection
#      and the UserProfile.objects.create() call.
#   4. In register.html, remove the security answer label and input field.
#   5. In urls.py, remove the forgot-password/ path.
#   6. Delete the forgot_password.html template.
#   7. In login.html, remove the "Forgot password?" link.
#   8. Replace  UserProfile.objects.create(user=user, security_answer=security_answer) with UserProfile.objects.create(user=user) in register_view (above).

def forgot_password_view(request):
    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        answer = request.POST.get('security_answer', '').strip()
        new_password = request.POST.get('new_password', '')
        confirm_password = request.POST.get('confirm_password', '')

        try:
            user = User.objects.get(username=username)
            profile = user.profile
        except (User.DoesNotExist, UserProfile.DoesNotExist):
            messages.error(request, 'Incorrect username or answer.')
            return render(request, 'notes/forgot_password.html')

        if profile.security_answer.lower() != answer.lower():
            messages.error(request, 'Incorrect username or answer.')
            return render(request, 'notes/forgot_password.html')

        if not new_password or new_password != confirm_password:
            messages.error(request, 'Passwords do not match or are empty.')
            return render(request, 'notes/forgot_password.html')

        user.password = new_password  # FLAW 4 EXPLANATION BELOW IN LINE 101
        # FIX: Replace the line above with 
        # user.set_password(new_password)
        # which hashes the new password before saving.
        user.save()
        messages.success(request, 'Password reset. You can now log in.')
        return redirect('login')

    return render(request, 'notes/forgot_password.html')


def login_view(request):
    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        # FLAW 4 (A02:2021 - Cryptographic Failures): Direct plaintext comparison.
        # see lines 86 33
        # Because passwords are stored unhashed, authenticate() cannot be used.
        # The raw password field is compared as a plain string.
        try:
            user_obj = User.objects.get(username=username)
            if user_obj.password == password:
                login(request, user_obj)
                return redirect('note_list')
        except User.DoesNotExist:
            pass
        # FIX: Delete the entire try/except block above and replace with:
        # from django.contrib.auth import authenticate
        # user = authenticate(request, username=username, password=password)
        # if user is not None:
        #     login(request, user)
        #     return redirect('note_list')
        messages.error(request, 'Incorrect username or password. Try again.')
    return render(request, 'notes/login.html')


def logout_view(request):
    logout(request)
    return redirect('login')


@login_required
def note_list(request):
    query = request.GET.get('q', '').strip()
    if query:
        # FLAW 2 (A03:2021 - Injection): 
        # Raw SQL built with string formatting.
        # The search term is concatenated directly into the query without parameterization.
        # An attacker can inject SQL to extract any data desired.
        # Example SQL attack search: ' UNION SELECT id, username||':'||password, '' FROM auth_user--
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, title, text_body FROM notes_note"
                f" WHERE owner_id = {request.user.id} AND title LIKE '%{query}%'"
            )
            rows = cursor.fetchall()
        notes = [Note(id=r[0], title=r[1], text_body=r[2]) for r in rows]
        # FIX: Use the ORM which generates parameterized queries automatically:
        # notes = list(Note.objects.filter(owner=request.user, title__icontains=query))
    else:
        notes = list(Note.objects.filter(owner=request.user).order_by('title'))
    return render(request, 'notes/note_list.html', {'notes': notes, 'query': query})


@login_required
def note_create(request):
    if request.method == 'POST':
        title = request.POST.get('title', '').strip()
        text_body = request.POST.get('body', '').strip()
        if not title:
            messages.error(request, 'You must enter a title.')
            return render(request, 'notes/note_form.html', {'action': 'Create'})
        Note.objects.create(owner=request.user, title=title, text_body=text_body)
        return redirect('note_list')
    return render(request, 'notes/note_form.html', {'action': 'Create'})


@login_required
def note_detail(request, pk):
    # FLAW 1 (A01:2021 - Broken Access Control): Missing ownership check(IDOR).
    # Any user can view any note by changing the pk in the URL.
    # for example visiting /notes/1/ while logged in as a different user exposes that note.
    note = get_object_or_404(Note, pk=pk)
    # FIX: Enforce that the note belongs to the requesting user by adding an ownership check
    # note = get_object_or_404(Note, pk=pk, owner=request.user)
    return render(request, 'notes/note_detail.html', {'note': note})


@login_required
def note_edit(request, pk):
    # FLAW 1 (A01:2021 - Broken Access Control): Missing ownership check (IDOR).
    note = get_object_or_404(Note, pk=pk)
    # FIX: note = get_object_or_404(Note, pk=pk, owner=request.user)
    if request.method == 'POST':
        title = request.POST.get('title', '').strip()
        text_body = request.POST.get('body', '').strip()
        if not title:
            messages.error(request, 'You must enter a title.')
            return render(request, 'notes/note_form.html', {'action': 'Edit', 'note': note})
        note.title = title
        note.text_body = text_body
        note.save()
        return redirect('note_detail', pk=note.pk)
    return render(request, 'notes/note_form.html', {'action': 'Edit', 'note': note})


@login_required
def note_delete(request, pk):
    # FLAW 1 (A01:2021 - Broken Access Control): Missing ownership check (IDOR).
    note = get_object_or_404(Note, pk=pk)
    # FIX: note = get_object_or_404(Note, pk=pk, owner=request.user)
    if request.method == 'POST':
        note.delete()
        return redirect('note_list')
    return render(request, 'notes/note_confirm_delete.html', {'note': note})
