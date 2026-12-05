from django.contrib.auth import login
from django.shortcuts import redirect, render

from .forms import SignUpForm
from .models import Consent


def sign_up(request):
    """Create an account. The e-signature is just the typed full name."""
    form = SignUpForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        signature = form.cleaned_data["signature"]
        Consent.objects.create(user=user, typed_name=signature)
        login(request, user)
        return redirect("onboarding")
    return render(request, "accounts/sign_up.html", {"form": form})


def sign_out_everywhere(request):
    request.user.sessions.all().delete()
    return redirect("home")
