{{-- // ruleid: autosp.cwe79.blade-raw-output --}}
<p>{!! $comment->body !!}</p>
{{-- // ruleid: autosp.cwe79.blade-raw-output --}}
<p>{!! nl2br($comment->body) !!}</p>
{{-- // ok: autosp.cwe79.blade-raw-output --}}
<p>{{ $comment->body }}</p>
{{-- // ok: autosp.cwe79.blade-raw-output --}}
<p>{!! e($comment->body) !!}</p>
{{-- // ok: autosp.cwe79.blade-raw-output --}}
<p>{!! csrf_field() !!}</p>
{{-- // ok: autosp.cwe79.blade-raw-output --}}
<p>{!! $threads->links() !!}</p>
{{-- // ok: autosp.cwe79.blade-raw-output --}}
<p>@{!! $shown !!}</p>
{{-- // ruleid: autosp.cwe79.escaped-for-the-wrong-place --}}
<a class={{ $name }}>x</a>
{{-- // ok: autosp.cwe79.escaped-for-the-wrong-place --}}
<a class="{{ $name }}">x</a>
