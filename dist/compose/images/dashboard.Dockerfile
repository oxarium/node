# The dashboard's static build (npm run build) under /dashboard, for COPY --from in the console
# image. Context: the dashboard's build output directory.
FROM scratch
COPY . /dashboard
