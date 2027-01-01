@extends('layout')
@section('content')
<p>{{ $q }}</p>
@if ($n > 3)
  {!! $q !!}
@endif
@foreach ([$bio] as $b)
  <a href={{ $b }}>x</a> {!! nl2br(e($b)) !!}
@endforeach
<x-card :body="$bio" class="z" />
@endsection
