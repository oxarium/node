# What the code keeps in files beside itself lies in /data, where a disk can be, and has a link in its place.
# $KEPT: `shop.db`, and `store/` for a folder that has nothing else in it. $@: the folders that the code runs in.
mkdir -p /data
for folder; do
    cd "$folder"
    for kept in $KEPT; do
        place=${kept%/} to=/data
        [ "$place" != "$kept" ] || to=/data/${kept##*/}
        if [ -d "$place" ]; then cp -R "$place/." /data; elif [ -e "$place" ]; then cp "$place" "$to"; fi
        rm -rf "$place"
        # The folders on the way belong to whoever runs the code, as they would if it made them.
        new=$place
        while [ ! -e "$(dirname "$new")" ]; do new=$(dirname "$new"); done
        mkdir -p "$(dirname "$place")"
        ln -s "$to" "$place"
        chown -hR 10001:10001 "$new"
    done
done
chown -R 10001:10001 /data
